// SPDX-License-Identifier: MIT
// C/LLVM GuestVA provenance and scalar lowering frontend.

#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/Twine.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/Compiler.h"
#include "llvm/Support/TypeSize.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdlib>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

using namespace llvm;

namespace {

struct FunctionStats {
  std::string Name;
  std::vector<std::string> Roots;
  uint64_t PrivateLoads = 0;
  uint64_t PrivateStores = 0;
  uint64_t GuestLoads = 0;
  uint64_t GuestStores = 0;
  uint64_t GuestFpLoads = 0;
  uint64_t GuestFpStores = 0;
  uint64_t GuestF32Loads = 0;
  uint64_t GuestF64Loads = 0;
  uint64_t GuestF32Stores = 0;
  uint64_t GuestF64Stores = 0;
  uint64_t GuestV128Loads = 0;
  uint64_t GuestV128Stores = 0;
  uint64_t GuestBulkCopies = 0;
  uint64_t GuestBulkFills = 0;
  uint64_t GuestGEPs = 0;
  uint64_t GuestPhis = 0;
  uint64_t GuestSelects = 0;
  uint64_t GuestCasts = 0;
  uint64_t CallsWithGuestArgs = 0;
  uint64_t NestedGuestPointerFields = 0;
  std::vector<std::string> Flow;
};

struct AccessRewrite {
  Instruction *Inst;
  bool IsLoad;
  std::string Stub;
};

struct BulkRewrite {
  MemIntrinsic *Inst;
  std::string Stub;
  bool IsFill;
};

[[noreturn]] void reject(const Instruction *I, const Twine &Why) {
  errs() << "KWFEX_GUESTVA_REJECT " << Why;
  if (I) {
    errs() << " at ";
    I->print(errs());
  }
  errs() << "\n";
  std::exit(1);
}

std::string jsonEscape(StringRef S) {
  std::string Out;
  for (unsigned char C : S) {
    switch (C) {
    case '"': Out += "\\\""; break;
    case '\\': Out += "\\\\"; break;
    case '\n': Out += "\\n"; break;
    case '\r': Out += "\\r"; break;
    case '\t': Out += "\\t"; break;
    default:
      if (C < 0x20) Out += '?';
      else Out += static_cast<char>(C);
    }
  }
  return Out;
}

unsigned pointerAS(const Value *V) {
  auto *PT = dyn_cast<PointerType>(V->getType());
  return PT ? PT->getAddressSpace() : 0;
}

std::string rawLoadName(unsigned Bits) {
  if (Bits == 8) return "__kwfex_gva_raw_load_u8";
  if (Bits == 16) return "__kwfex_gva_raw_load_u16";
  if (Bits == 32) return "__kwfex_gva_raw_load_u32";
  if (Bits == 64) return "__kwfex_gva_raw_load_u64";
  if (Bits == 128) return "__kwfex_gva_raw_load_v128";
  return {};
}

std::string rawStoreName(unsigned Bits) {
  if (Bits == 8) return "__kwfex_gva_raw_store_u8";
  if (Bits == 16) return "__kwfex_gva_raw_store_u16";
  if (Bits == 32) return "__kwfex_gva_raw_store_u32";
  if (Bits == 64) return "__kwfex_gva_raw_store_u64";
  if (Bits == 128) return "__kwfex_gva_raw_store_v128";
  return {};
}

std::string valueLabel(const Value *V) {
  return V->hasName() ? V->getName().str() : "<unnamed>";
}

unsigned guestValueBits(Type *T, const DataLayout &DL, const Instruction *I) {
  if (auto *IT = dyn_cast<IntegerType>(T)) {
    const unsigned Bits = IT->getBitWidth();
    if (Bits == 8 || Bits == 16 || Bits == 32 || Bits == 64) return Bits;
    reject(I, "UNSUPPORTED_GUEST_INTEGER_WIDTH");
  }
  if (auto *PT = dyn_cast<PointerType>(T)) {
    if (PT->getAddressSpace() != 1 || DL.getPointerSizeInBits(1) != 64)
      reject(I, "GUEST_POINTER_WIDTH_MUST_BE_64");
    return 64;
  }
  // Keep IEEE payload bits intact through the existing #92 integer marker
  // ABI. The Wasm integer access is bitcast back to f32/f64, preserving NaNs
  // and signed zero without changing the raw-memory marker contract.
  if (T->isFloatTy()) return 32;
  if (T->isDoubleTy()) return 64;
  if (auto *VT = dyn_cast<FixedVectorType>(T)) {
    const TypeSize LaneBits = VT->getElementType()->getPrimitiveSizeInBits();
    if (LaneBits.isScalable() || VT->getNumElements() * LaneBits.getFixedValue() != 128)
      reject(I, "UNSUPPORTED_GUEST_VECTOR_WIDTH");
    Type *LaneTy = VT->getElementType();
    if (!LaneTy->isIntegerTy(8) && !LaneTy->isIntegerTy(16) &&
        !LaneTy->isIntegerTy(32) && !LaneTy->isIntegerTy(64) &&
        !LaneTy->isFloatTy() && !LaneTy->isDoubleTy())
      reject(I, "UNSUPPORTED_GUEST_VECTOR_ELEMENT_TYPE");
    return 128;
  }
  reject(I, "UNSUPPORTED_GUEST_MEMORY_TYPE");
}

void writeReport(const Module &M, const DataLayout &DL,
                 const std::vector<FunctionStats> &PerFunction) {
  const char *Path = std::getenv("KWFEX_GUESTVA_REPORT");
  if (!Path || !*Path) return;

  uint64_t PrivateLoads = 0, PrivateStores = 0, GuestLoads = 0, GuestStores = 0;
  uint64_t GuestFpLoads = 0, GuestFpStores = 0;
  uint64_t GuestF32Loads = 0, GuestF64Loads = 0, GuestF32Stores = 0, GuestF64Stores = 0;
  uint64_t GuestV128Loads = 0, GuestV128Stores = 0, GuestBulkCopies = 0, GuestBulkFills = 0;
  uint64_t GEPs = 0, Phis = 0, Selects = 0, Casts = 0, Calls = 0, Nested = 0;
  std::ostringstream O;
  O << "{\n  \"schema\":\"kwfex.guestva-provenance.v1\",\n"
    << "  \"target_triple\":\"" << jsonEscape(M.getTargetTriple().str()) << "\",\n"
    << "  \"guest_address_space\":1,\n  \"guest_pointer_bits\":"
    << DL.getPointerSizeInBits(1) << ",\n  \"functions\":[\n";

  bool First = true;
  std::vector<std::string> AllFlow;
  for (const FunctionStats &F : PerFunction) {
    if (!First) O << ",\n";
    First = false;
    O << "    {\"name\":\"" << jsonEscape(F.Name) << "\",\"guest_roots\":[";
    for (size_t I = 0; I < F.Roots.size(); ++I) {
      if (I) O << ',';
      O << "\"" << jsonEscape(F.Roots[I]) << "\"";
    }
    for (const std::string &Flow : F.Flow) AllFlow.push_back(Flow);
    O << "],\"private_loads\":" << F.PrivateLoads
      << ",\"private_stores\":" << F.PrivateStores
      << ",\"guest_loads\":" << F.GuestLoads
      << ",\"guest_stores\":" << F.GuestStores
      << ",\"guest_fp_loads\":" << F.GuestFpLoads
      << ",\"guest_fp_stores\":" << F.GuestFpStores
      << ",\"guest_f32_loads\":" << F.GuestF32Loads
      << ",\"guest_f64_loads\":" << F.GuestF64Loads
      << ",\"guest_f32_stores\":" << F.GuestF32Stores
      << ",\"guest_f64_stores\":" << F.GuestF64Stores
      << ",\"guest_v128_loads\":" << F.GuestV128Loads
      << ",\"guest_v128_stores\":" << F.GuestV128Stores
      << ",\"guest_bulk_copies\":" << F.GuestBulkCopies
      << ",\"guest_bulk_fills\":" << F.GuestBulkFills
      << ",\"guest_geps\":" << F.GuestGEPs
      << ",\"guest_phi_merges\":" << F.GuestPhis
      << ",\"guest_select_merges\":" << F.GuestSelects
      << ",\"guest_same_space_casts\":" << F.GuestCasts
      << ",\"calls_with_guest_args\":" << F.CallsWithGuestArgs
      << ",\"private_loads_of_64bit_guest_pointer_fields\":"
      << F.NestedGuestPointerFields << "}";
    PrivateLoads += F.PrivateLoads;
    PrivateStores += F.PrivateStores;
    GuestLoads += F.GuestLoads;
    GuestStores += F.GuestStores;
    GuestFpLoads += F.GuestFpLoads;
    GuestFpStores += F.GuestFpStores;
    GuestF32Loads += F.GuestF32Loads;
    GuestF64Loads += F.GuestF64Loads;
    GuestF32Stores += F.GuestF32Stores;
    GuestF64Stores += F.GuestF64Stores;
    GuestV128Loads += F.GuestV128Loads;
    GuestV128Stores += F.GuestV128Stores;
    GuestBulkCopies += F.GuestBulkCopies;
    GuestBulkFills += F.GuestBulkFills;
    GEPs += F.GuestGEPs;
    Phis += F.GuestPhis;
    Selects += F.GuestSelects;
    Casts += F.GuestCasts;
    Calls += F.CallsWithGuestArgs;
    Nested += F.NestedGuestPointerFields;
  }
  O << "\n  ],\n  \"totals\":{\"private_loads\":" << PrivateLoads
    << ",\"private_stores\":" << PrivateStores
    << ",\"guest_loads\":" << GuestLoads
    << ",\"guest_stores\":" << GuestStores
    << ",\"guest_fp_loads\":" << GuestFpLoads
    << ",\"guest_fp_stores\":" << GuestFpStores
    << ",\"guest_f32_loads\":" << GuestF32Loads
    << ",\"guest_f64_loads\":" << GuestF64Loads
    << ",\"guest_f32_stores\":" << GuestF32Stores
    << ",\"guest_f64_stores\":" << GuestF64Stores
    << ",\"guest_v128_loads\":" << GuestV128Loads
    << ",\"guest_v128_stores\":" << GuestV128Stores
    << ",\"guest_bulk_copies\":" << GuestBulkCopies
    << ",\"guest_bulk_fills\":" << GuestBulkFills
    << ",\"guest_geps\":" << GEPs
    << ",\"guest_phi_merges\":" << Phis
    << ",\"guest_select_merges\":" << Selects
    << ",\"guest_same_space_casts\":" << Casts
    << ",\"calls_with_guest_args\":" << Calls
    << ",\"private_loads_of_64bit_guest_pointer_fields\":" << Nested
    << "},\n  \"pointer_flow\":[";
  for (size_t I = 0; I < AllFlow.size(); ++I) {
    if (I) O << ',';
    O << AllFlow[I];
  }
  O << "],\n  \"unsupported_guest_ops\":\"rejected before Wasm emission\"\n}\n";

  std::ofstream File(Path, std::ios::binary);
  if (!File) reject(nullptr, "CANNOT_WRITE_PROVENANCE_REPORT");
  File << O.str();
  if (!File) reject(nullptr, "FAILED_WRITING_PROVENANCE_REPORT");
}

class GuestVaFrontendPass : public PassInfoMixin<GuestVaFrontendPass> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    const DataLayout &DL = M.getDataLayout();
    if (DL.getPointerSizeInBits(1) != 64)
      reject(nullptr, "GUEST_ADDRESS_SPACE_1_MUST_HAVE_64BIT_POINTERS");

    std::vector<FunctionStats> Stats;
    SmallVector<AccessRewrite, 32> Rewrites;
    SmallVector<BulkRewrite, 8> BulkRewrites;
    for (Function &F : M) {
      if (F.isDeclaration()) continue;
      FunctionStats FS;
      FS.Name = F.getName().str();
      for (Argument &A : F.args()) {
        if (pointerAS(&A) > 1)
          reject(nullptr, "UNSUPPORTED_POINTER_ADDRESS_SPACE_IN_FUNCTION_ARGUMENT");
        if (pointerAS(&A) == 1) {
          FS.Roots.push_back(A.hasName() ? A.getName().str() : "<unnamed>");
          FS.Flow.push_back("{\"function\":\"" + jsonEscape(FS.Name) +
                            "\",\"kind\":\"typed_guest_root\",\"value\":\"" +
                            jsonEscape(valueLabel(&A)) + "\",\"address_space\":1,\"bits\":64}");
        }
      }

      for (Instruction &I : instructions(F)) {
        if (auto *ASC = dyn_cast<AddrSpaceCastInst>(&I)) {
          if (pointerAS(ASC->getOperand(0)) != pointerAS(ASC))
            reject(ASC, "AMBIGUOUS_PRIVATE_GUEST_ADDRESS_SPACE_CAST");
        }
        if (auto *I2P = dyn_cast<IntToPtrInst>(&I)) {
          if (pointerAS(I2P) == 1)
            reject(I2P, "UNROOTED_INTEGER_TO_GUEST_POINTER");
        }
        if (auto *P2I = dyn_cast<PtrToIntInst>(&I)) {
          if (pointerAS(P2I->getPointerOperand()) == 1)
            reject(P2I, "GUEST_POINTER_INTEGER_CAST_LOSES_PROVENANCE");
        }
        if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
          if (GEP->getPointerAddressSpace() == 1) {
            ++FS.GuestGEPs;
            FS.Flow.push_back("{\"function\":\"" + jsonEscape(FS.Name) +
                              "\",\"kind\":\"guest_gep\",\"base\":\"" +
                              jsonEscape(valueLabel(GEP->getPointerOperand())) +
                              "\",\"result\":\"" + jsonEscape(valueLabel(GEP)) +
                              "\",\"address_space\":1,\"pointer_bits\":64}");
          }
          else if (GEP->getPointerAddressSpace() > 1)
            reject(GEP, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
        }
        if (auto *P = dyn_cast<PHINode>(&I)) {
          if (pointerAS(P) == 1) {
            ++FS.GuestPhis;
            FS.Flow.push_back("{\"function\":\"" + jsonEscape(FS.Name) +
                              "\",\"kind\":\"guest_phi\",\"result\":\"" +
                              jsonEscape(valueLabel(P)) + "\",\"incoming_count\":" +
                              std::to_string(P->getNumIncomingValues()) +
                              ",\"address_space\":1,\"pointer_bits\":64}");
          }
          else if (pointerAS(P) > 1) reject(P, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
        }
        if (auto *S = dyn_cast<SelectInst>(&I)) {
          if (pointerAS(S) == 1) {
            ++FS.GuestSelects;
            FS.Flow.push_back("{\"function\":\"" + jsonEscape(FS.Name) +
                              "\",\"kind\":\"guest_select\",\"true_value\":\"" +
                              jsonEscape(valueLabel(S->getTrueValue())) + "\",\"false_value\":\"" +
                              jsonEscape(valueLabel(S->getFalseValue())) +
                              "\",\"address_space\":1,\"pointer_bits\":64}");
          }
          else if (pointerAS(S) > 1) reject(S, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
        }
        if (auto *BC = dyn_cast<BitCastInst>(&I)) {
          if (pointerAS(BC) == 1) {
            ++FS.GuestCasts;
            FS.Flow.push_back("{\"function\":\"" + jsonEscape(FS.Name) +
                              "\",\"kind\":\"guest_same_space_cast\",\"address_space\":1,\"pointer_bits\":64}");
          }
          else if (pointerAS(BC) > 1) reject(BC, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
        }
        if (auto *CB = dyn_cast<CallBase>(&I)) {
          bool HasGuestArg = false;
          const bool HasGuestResult = pointerAS(CB) == 1;
          std::string GuestArgIndexes;
          unsigned ArgIndex = 0;
          for (Value *Arg : CB->args()) {
            if (pointerAS(Arg) == 1) {
              HasGuestArg = true;
              if (!GuestArgIndexes.empty()) GuestArgIndexes += ',';
              GuestArgIndexes += std::to_string(ArgIndex);
            }
            else if (pointerAS(Arg) > 1) reject(CB, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
            ++ArgIndex;
          }
          if (HasGuestArg || HasGuestResult) {
            ++FS.CallsWithGuestArgs;
            const Value *Called = CB->getCalledOperand();
            FS.Flow.push_back("{\"function\":\"" + jsonEscape(FS.Name) +
                              "\",\"kind\":\"typed_guest_call\",\"callee\":\"" +
                              jsonEscape(valueLabel(Called)) + "\",\"guest_argument_indexes\":[" +
                              GuestArgIndexes + "],\"guest_pointer_result\":" +
                              (HasGuestResult ? "true" : "false") +
                              ",\"address_space\":1,\"pointer_bits\":64}");
          }
        }
        if (auto *LI = dyn_cast<LoadInst>(&I)) {
          const unsigned AS = pointerAS(LI->getPointerOperand());
          if (AS > 1) reject(LI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
          if (AS == 0) {
            ++FS.PrivateLoads;
            if (auto *PT = dyn_cast<PointerType>(LI->getType())) {
              if (PT->getAddressSpace() == 1) {
                if (DL.getPointerSizeInBits(1) != 64)
                  reject(LI, "NESTED_GUEST_POINTER_FIELD_NARROWED");
                ++FS.NestedGuestPointerFields;
                FS.Flow.push_back("{\"function\":\"" + jsonEscape(FS.Name) +
                                  "\",\"kind\":\"nested_private_guest_pointer_field\",\"storage_space\":0,\"value_space\":1,\"value_bits\":64,\"result\":\"" +
                                  jsonEscape(valueLabel(LI)) + "\"}");
              }
            }
          } else {
            if (LI->isAtomic() || LI->isVolatile())
              reject(LI, "UNSUPPORTED_GUEST_ATOMIC_OR_VOLATILE_LOAD");
            const unsigned Bits = guestValueBits(LI->getType(), DL, LI);
            Rewrites.push_back({LI, true, rawLoadName(Bits)});
            ++FS.GuestLoads;
            if (Bits == 128) {
              ++FS.GuestV128Loads;
            } else if (LI->getType()->isFloatingPointTy()) {
              ++FS.GuestFpLoads;
              if (LI->getType()->isFloatTy()) ++FS.GuestF32Loads;
              else if (LI->getType()->isDoubleTy()) ++FS.GuestF64Loads;
            }
          }
        } else if (auto *SI = dyn_cast<StoreInst>(&I)) {
          const unsigned AS = pointerAS(SI->getPointerOperand());
          if (AS > 1) reject(SI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
          if (AS == 0) {
            ++FS.PrivateStores;
          } else {
            if (SI->isAtomic() || SI->isVolatile())
              reject(SI, "UNSUPPORTED_GUEST_ATOMIC_OR_VOLATILE_STORE");
            const unsigned Bits = guestValueBits(SI->getValueOperand()->getType(), DL, SI);
            Rewrites.push_back({SI, false, rawStoreName(Bits)});
            ++FS.GuestStores;
            if (Bits == 128) {
              ++FS.GuestV128Stores;
            } else if (SI->getValueOperand()->getType()->isFloatingPointTy()) {
              ++FS.GuestFpStores;
              if (SI->getValueOperand()->getType()->isFloatTy()) ++FS.GuestF32Stores;
              else if (SI->getValueOperand()->getType()->isDoubleTy()) ++FS.GuestF64Stores;
            }
          }
        } else if (auto *RMW = dyn_cast<AtomicRMWInst>(&I)) {
          if (pointerAS(RMW->getPointerOperand()) == 1)
            reject(RMW, "UNSUPPORTED_GUEST_ATOMIC_RMW");
        } else if (auto *CX = dyn_cast<AtomicCmpXchgInst>(&I)) {
          if (pointerAS(CX->getPointerOperand()) == 1)
            reject(CX, "UNSUPPORTED_GUEST_CMPXCHG");
        } else if (auto *MI = dyn_cast<MemIntrinsic>(&I)) {
          const unsigned DestAS = pointerAS(MI->getRawDest());
          if (DestAS > 1)
            reject(MI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
          if (DestAS == 1) {
            if (MI->isVolatile())
              reject(MI, "UNSUPPORTED_GUEST_VOLATILE_BULK_MEMORY");
            if (auto *MT = dyn_cast<MemTransferInst>(MI)) {
              const unsigned SourceAS = pointerAS(MT->getRawSource());
              if (SourceAS > 1)
                reject(MI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
              if (SourceAS != 1)
                reject(MI, "UNSUPPORTED_GUEST_BULK_CROSS_MEMORY");
              BulkRewrites.push_back({MI, "__kwfex_gva_raw_memcpy_gg", false});
              ++FS.GuestBulkCopies;
            } else if (isa<MemSetInst>(MI)) {
              BulkRewrites.push_back({MI, "__kwfex_gva_raw_memset_g", true});
              ++FS.GuestBulkFills;
            } else {
              reject(MI, "UNSUPPORTED_GUEST_BULK_INTRINSIC");
            }
          } else if (auto *MT = dyn_cast<MemTransferInst>(MI)) {
            if (pointerAS(MT->getRawSource()) > 1)
              reject(MI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
            if (pointerAS(MT->getRawSource()) == 1)
              reject(MI, "UNSUPPORTED_GUEST_BULK_CROSS_MEMORY");
          }
        }
      }
      Stats.push_back(std::move(FS));
    }

    LLVMContext &C = M.getContext();
    Type *I32 = Type::getInt32Ty(C);
    Type *I64 = Type::getInt64Ty(C);
    for (const AccessRewrite &R : Rewrites) {
      if (R.Stub.empty()) reject(R.Inst, "UNSUPPORTED_GUEST_INTEGER_WIDTH");
      IRBuilder<> B(R.Inst);
      if (R.IsLoad) {
        auto *LI = cast<LoadInst>(R.Inst);
        Type *ResultTy = LI->getType();
        if (ResultTy->isVectorTy()) {
          FunctionType *FT = FunctionType::get(ResultTy, {I64}, false);
          FunctionCallee Stub = M.getOrInsertFunction(R.Stub, FT);
          Value *VA = B.CreatePtrToInt(LI->getPointerOperand(), I64, "kwfex.gva.addr");
          Value *Raw = B.CreateCall(Stub, {VA}, "kwfex.gva.raw.load.v128");
          LI->replaceAllUsesWith(Raw);
          LI->eraseFromParent();
          continue;
        }
        const bool Is64 = R.Stub.find("_u64") != std::string::npos;
        FunctionType *FT = FunctionType::get(Is64 ? I64 : I32,
                                             {I64}, false);
        FunctionCallee Stub = M.getOrInsertFunction(R.Stub, FT);
        Value *VA = B.CreatePtrToInt(LI->getPointerOperand(), I64, "kwfex.gva.addr");
        Value *Raw = B.CreateCall(Stub, {VA}, "kwfex.gva.raw.load");
        Value *Replacement = Raw;
        if (ResultTy->isFloatingPointTy())
          Replacement = B.CreateBitCast(Raw, ResultTy, "kwfex.gva.load.fp.bits");
        else if (ResultTy->isIntegerTy() && ResultTy != Raw->getType())
          Replacement = B.CreateTrunc(Raw, ResultTy, "kwfex.gva.load.narrow");
        else if (ResultTy->isPointerTy())
          Replacement = B.CreateIntToPtr(Raw, ResultTy, "kwfex.gva.load.pointer");
        LI->replaceAllUsesWith(Replacement);
        LI->eraseFromParent();
      } else {
        auto *SI = cast<StoreInst>(R.Inst);
        Value *ValueToStore = SI->getValueOperand();
        Type *StoreTy = ValueToStore->getType();
        if (StoreTy->isVectorTy()) {
          FunctionType *FT = FunctionType::get(Type::getVoidTy(C), {I64, StoreTy}, false);
          FunctionCallee Stub = M.getOrInsertFunction(R.Stub, FT);
          Value *VA = B.CreatePtrToInt(SI->getPointerOperand(), I64, "kwfex.gva.addr");
          B.CreateCall(Stub, {VA, ValueToStore});
          SI->eraseFromParent();
          continue;
        }
        unsigned Bits = StoreTy->isPointerTy() ? 64 : 0;
        if (auto *IT = dyn_cast<IntegerType>(StoreTy)) Bits = IT->getBitWidth();
        else if (StoreTy->isFloatTy()) Bits = 32;
        else if (StoreTy->isDoubleTy()) Bits = 64;
        else if (!StoreTy->isPointerTy()) reject(SI, "UNSUPPORTED_GUEST_MEMORY_TYPE");
        Type *ArgTy = (Bits == 64) ? I64 : I32;
        if (StoreTy->isPointerTy())
          ValueToStore = B.CreatePtrToInt(ValueToStore, I64, "kwfex.gva.store.pointer");
        else if (StoreTy->isFloatingPointTy())
          ValueToStore = B.CreateBitCast(ValueToStore, ArgTy, "kwfex.gva.store.fp.bits");
        else if (Bits < 32)
          ValueToStore = B.CreateZExt(ValueToStore, I32, "kwfex.gva.store.extend");
        FunctionType *FT = FunctionType::get(Type::getVoidTy(C), {I64, ArgTy}, false);
        FunctionCallee Stub = M.getOrInsertFunction(R.Stub, FT);
        Value *VA = B.CreatePtrToInt(SI->getPointerOperand(), I64, "kwfex.gva.addr");
        B.CreateCall(Stub, {VA, ValueToStore});
        SI->eraseFromParent();
      }
    }

    for (const BulkRewrite &R : BulkRewrites) {
      MemIntrinsic *MI = R.Inst;
      IRBuilder<> B(MI);
      Value *Dest = B.CreatePtrToInt(MI->getRawDest(), I64, "kwfex.gva.bulk.dest");
      Value *Length = MI->getLength();
      if (Length->getType() != I64) {
        auto *LenTy = dyn_cast<IntegerType>(Length->getType());
        if (!LenTy) reject(MI, "UNSUPPORTED_GUEST_BULK_LENGTH_TYPE");
        const unsigned Width = LenTy->getBitWidth();
        if (Width < 64) Length = B.CreateZExt(Length, I64, "kwfex.gva.bulk.length");
        else if (Width > 64) reject(MI, "UNSUPPORTED_GUEST_BULK_LENGTH_WIDTH");
      }
      if (R.IsFill) {
        auto *MS = cast<MemSetInst>(MI);
        Value *Fill = B.CreateZExt(MS->getValue(), I32, "kwfex.gva.bulk.fill");
        FunctionType *FT = FunctionType::get(Type::getVoidTy(C), {I64, I32, I64}, false);
        FunctionCallee Stub = M.getOrInsertFunction(R.Stub, FT);
        B.CreateCall(Stub, {Dest, Fill, Length});
      } else {
        auto *MT = cast<MemTransferInst>(MI);
        Value *Source = B.CreatePtrToInt(MT->getRawSource(), I64, "kwfex.gva.bulk.source");
        FunctionType *FT = FunctionType::get(Type::getVoidTy(C), {I64, I64, I64}, false);
        FunctionCallee Stub = M.getOrInsertFunction(R.Stub, FT);
        B.CreateCall(Stub, {Dest, Source, Length});
      }
      MI->eraseFromParent();
    }

    writeReport(M, DL, Stats);
    uint64_t GuestFpLoads = 0, GuestFpStores = 0;
    uint64_t GuestF32Loads = 0, GuestF64Loads = 0, GuestF32Stores = 0, GuestF64Stores = 0;
    uint64_t GuestV128Loads = 0, GuestV128Stores = 0, GuestBulkCopies = 0, GuestBulkFills = 0;
    for (const FunctionStats &F : Stats) {
      GuestFpLoads += F.GuestFpLoads;
      GuestFpStores += F.GuestFpStores;
      GuestF32Loads += F.GuestF32Loads;
      GuestF64Loads += F.GuestF64Loads;
      GuestF32Stores += F.GuestF32Stores;
      GuestF64Stores += F.GuestF64Stores;
      GuestV128Loads += F.GuestV128Loads;
      GuestV128Stores += F.GuestV128Stores;
      GuestBulkCopies += F.GuestBulkCopies;
      GuestBulkFills += F.GuestBulkFills;
    }
    errs() << "KWFEX_GUESTVA_LOWERED functions=" << Stats.size()
           << " accesses=" << Rewrites.size() << " guest_pointer_bits=64"
           << " guest_fp_loads=" << GuestFpLoads
           << " guest_fp_stores=" << GuestFpStores
           << " f32_loads=" << GuestF32Loads << " f64_loads=" << GuestF64Loads
           << " f32_stores=" << GuestF32Stores << " f64_stores=" << GuestF64Stores << "\n"
           << "KWFEX_GUESTVA_EXTENDED v128_loads=" << GuestV128Loads
           << " v128_stores=" << GuestV128Stores
           << " memory_copies=" << GuestBulkCopies
           << " memory_fills=" << GuestBulkFills << "\n";
    return PreservedAnalyses::none();
  }
};

} // namespace

// PassPlugin.h is not shipped by this runner's llvm-22-dev package. Keep the
// documented, versioned loader ABI declaration local; opt-22 provides the ABI.
struct KwfexPassPluginLibraryInfo {
  uint32_t APIVersion;
  const char *PluginName;
  const char *PluginVersion;
  void (*RegisterPassBuilderCallbacks)(PassBuilder &);
};

extern "C" LLVM_ATTRIBUTE_WEAK KwfexPassPluginLibraryInfo llvmGetPassPluginInfo() {
  const uint32_t ApiVersion = LLVM_VERSION_MAJOR >= 22 ? 2 : 1;
  return {ApiVersion, "KwfexGuestVaFrontend", LLVM_VERSION_STRING,
          [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                  if (Name != "kwfex-guestva-lower") return false;
                  MPM.addPass(GuestVaFrontendPass());
                  return true;
                });
          }};
}
