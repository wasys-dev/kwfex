// SPDX-License-Identifier: MIT
// C/LLVM GuestVA provenance and scalar lowering frontend.

#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/APInt.h"
#include "llvm/ADT/Twine.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/Compiler.h"
#include "llvm/Support/KnownBits.h"
#include "llvm/Support/ModRef.h"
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
  uint64_t BackingLoads = 0;
  uint64_t BackingStores = 0;
  uint64_t BackingV128Loads = 0;
  uint64_t BackingV128Stores = 0;
  uint64_t BackingV64VectorLoads = 0;
  uint64_t BackingV64VectorStores = 0;
  uint64_t BackingBulkCopies = 0;
  uint64_t BackingBulkFills = 0;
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
  bool Backing = false;
};

struct BulkRewrite {
  MemIntrinsic *Inst;
  std::string Stub;
  bool IsFill;
  bool Backing = false;
};

struct AtomicRewrite {
  Instruction *Inst;
  std::string ImportName;
  Type *ValueTy;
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

bool moduleUsesGuestAddressSpace1(const Module &M) {
  for (const Function &F : M) {
    if (F.getReturnType()->isPointerTy() &&
        cast<PointerType>(F.getReturnType())->getAddressSpace() == 1)
      return true;
    for (const Argument &A : F.args())
      if (pointerAS(&A) == 1) return true;
    for (const Instruction &I : instructions(F)) {
      if (pointerAS(&I) == 1) return true;
      for (const Use &Operand : I.operands())
        if (pointerAS(Operand.get()) == 1) return true;
    }
  }
  return false;
}

bool isBackingSlicePointer(Value *V, SmallPtrSetImpl<const Value *> &Seen) {
  if (!V || pointerAS(V) != 2) return false;
  if (!Seen.insert(V).second) return false;
  if (auto *I2P = dyn_cast<IntToPtrInst>(V))
    return I2P->getMetadata("kwfex.backing.slice.root") != nullptr;
  if (auto *GEP = dyn_cast<GetElementPtrInst>(V))
    return isBackingSlicePointer(GEP->getPointerOperand(), Seen);
  if (auto *BC = dyn_cast<BitCastInst>(V))
    return isBackingSlicePointer(BC->getOperand(0), Seen);
  if (auto *ASC = dyn_cast<AddrSpaceCastInst>(V))
    return pointerAS(ASC->getOperand(0)) == 2 &&
           isBackingSlicePointer(ASC->getOperand(0), Seen);
  return false;
}

bool isBackingSlicePointer(Value *V) {
  SmallPtrSet<const Value *, 16> Seen;
  return isBackingSlicePointer(V, Seen);
}

bool mulByExactConstant(BinaryOperator *Mul, uint64_t Constant,
                        Value *&Other) {
  if (!Mul || Mul->getOpcode() != Instruction::Mul ||
      !Mul->getType()->isIntegerTy()) return false;
  for (unsigned I = 0; I != 2; ++I) {
    auto *CI = dyn_cast<ConstantInt>(Mul->getOperand(I));
    if (CI && CI->getValue().getActiveBits() <= 64 &&
        CI->getValue().getZExtValue() == Constant) {
      Other = Mul->getOperand(1 - I);
      return true;
    }
  }
  return false;
}

bool matchMagicDiv255Root(Instruction *I, Value *&Numerator,
                          StringRef &Pattern) {
  // These are the exact unsigned reciprocal forms used for /255:
  // 32897 * 255 = 2^23 + 127 and 0x80808081 * 255 = 2^39 + 127.
  // On the proven u16 domain, both return floor(x / 255); anything outside
  // that domain is deliberately left in its original form.
  if (auto *Shift = dyn_cast<BinaryOperator>(I)) {
    if (Shift->getOpcode() != Instruction::LShr) return false;
    auto *ShiftAmount = dyn_cast<ConstantInt>(Shift->getOperand(1));
    if (!ShiftAmount || !Shift->getType()->isIntegerTy(32) ||
        ShiftAmount->getZExtValue() != 23) return false;
    Value *ProductOperand = nullptr;
    auto *Mul = dyn_cast<BinaryOperator>(Shift->getOperand(0));
    if (!mulByExactConstant(Mul, 32897, ProductOperand) ||
        !ProductOperand->getType()->isIntegerTy(32)) return false;
    Numerator = ProductOperand;
    Pattern = "magic_i32";
    return true;
  }

  auto *Trunc = dyn_cast<TruncInst>(I);
  if (!Trunc || !Trunc->getType()->isIntegerTy(32)) return false;
  auto *Shift = dyn_cast<BinaryOperator>(Trunc->getOperand(0));
  if (!Shift || Shift->getOpcode() != Instruction::LShr ||
      !Shift->getType()->isIntegerTy(64)) return false;
  auto *ShiftAmount = dyn_cast<ConstantInt>(Shift->getOperand(1));
  if (!ShiftAmount || ShiftAmount->getZExtValue() != 39) return false;
  Value *ProductOperand = nullptr;
  auto *Mul = dyn_cast<BinaryOperator>(Shift->getOperand(0));
  if (!mulByExactConstant(Mul, 0x80808081ULL, ProductOperand)) return false;
  auto *WideInput = dyn_cast<ZExtInst>(ProductOperand);
  if (!WideInput || !WideInput->getSrcTy()->isIntegerTy(32)) return false;
  Numerator = WideInput->getOperand(0);
  Pattern = "magic_i64";
  return true;
}

bool computeUnsignedUpperBound(Value *V, Instruction *At,
                               const DataLayout &DL, APInt &Maximum,
                               unsigned Depth = 0);

// Peels zext unconditionally, and peels trunc only when the truncated source is
// proven to fit inside the destination bit-width (so kvfex-narrow-u16-chain's
// `zext(trunc(x))` round-trips remain transparent to complementary-blend proofs).
static Value *stripPreservingCasts(Value *V, Instruction *At,
                                   const DataLayout &DL, unsigned Depth) {
  for (unsigned Steps = 0; Steps < 6 && V && Depth < 18; ++Steps) {
    if (auto *Z = dyn_cast<ZExtInst>(V)) {
      V = Z->getOperand(0);
      continue;
    }
    if (auto *T = dyn_cast<TruncInst>(V)) {
      Value *Src = T->getOperand(0);
      unsigned DstW = T->getType()->getIntegerBitWidth();
      unsigned SrcW = Src->getType()->getIntegerBitWidth();
      APInt SrcMax(SrcW, 0);
      if (computeUnsignedUpperBound(Src, At, DL, SrcMax, Depth + 2) &&
          SrcMax.getActiveBits() <= DstW) {
        V = Src;
        continue;
      }
    }
    break;
  }
  return V;
}

static bool isComplementaryPair(Value *W1, Value *W2, Instruction *At,
                                const DataLayout &DL, uint64_t &KOut,
                                unsigned Depth = 2) {
  if (Depth > 18) return false;
  W1 = stripPreservingCasts(W1, At, DL, Depth);
  W2 = stripPreservingCasts(W2, At, DL, Depth);
  auto matchOne = [&](Value *A, Value *B) -> bool {
    auto *BO = dyn_cast_or_null<BinaryOperator>(B);
    if (!BO) return false;
    if (BO->getOpcode() == Instruction::Sub) {
      auto *C = dyn_cast<ConstantInt>(BO->getOperand(0));
      if (!C || C->getValue().getActiveBits() > 16) return false;
      Value *Sub = stripPreservingCasts(BO->getOperand(1), At, DL, Depth + 1);
      if (Sub != A) return false;
      APInt AMax(A->getType()->getIntegerBitWidth(), 0);
      if (!computeUnsignedUpperBound(A, At, DL, AMax, Depth + 2)) return false;
      unsigned MaxW = std::max(AMax.getBitWidth(), C->getValue().getBitWidth());
      if (AMax.zext(MaxW).ugt(C->getValue().zext(MaxW))) return false;
      KOut = C->getZExtValue();
      return true;
    }
    if (BO->getOpcode() == Instruction::Xor) {
      ConstantInt *C = nullptr;
      Value *X = nullptr;
      if (auto *C1 = dyn_cast<ConstantInt>(BO->getOperand(1))) {
        X = stripPreservingCasts(BO->getOperand(0), At, DL, Depth + 1); C = C1;
      } else if (auto *C0 = dyn_cast<ConstantInt>(BO->getOperand(0))) {
        X = stripPreservingCasts(BO->getOperand(1), At, DL, Depth + 1); C = C0;
      }
      if (!C || X != A) return false;
      uint64_t K = C->getZExtValue();
      if (K != 255 && K != 65535) return false;
      APInt AMax(A->getType()->getIntegerBitWidth(), 0);
      if (!computeUnsignedUpperBound(A, At, DL, AMax, Depth + 2)) return false;
      unsigned MaxW = std::max(AMax.getBitWidth(), 32u);
      if (AMax.zext(MaxW).ugt(APInt(MaxW, K))) return false;
      KOut = K;
      return true;
    }
    return false;
  };
  return matchOne(W1, W2) || matchOne(W2, W1);
}

// Proves tight upper bound for complementary-weight bilinear blend expressions:
//   mul(A, W) + mul(B, K - W) + C <= max(A_max, B_max) * K + C_max
// (including LLVM's canonicalized `(mul(A, W) + C) + mul(B, K - W)` shape).
static bool tryComplementaryBlendBound(BinaryOperator *Add, Instruction *At,
                                       const DataLayout &DL, APInt &OutBound,
                                       unsigned Depth) {
  if (!Add || Add->getOpcode() != Instruction::Add || Depth > 16) return false;
  const unsigned Width = Add->getType()->getIntegerBitWidth();
  auto checkTwoMuls = [&](Value *M1V, Value *M2V, const APInt &Extra) -> bool {
    auto *M1 = dyn_cast_or_null<BinaryOperator>(
        stripPreservingCasts(M1V, At, DL, Depth + 1));
    auto *M2 = dyn_cast_or_null<BinaryOperator>(
        stripPreservingCasts(M2V, At, DL, Depth + 1));
    if (!M1 || M1->getOpcode() != Instruction::Mul ||
        !M2 || M2->getOpcode() != Instruction::Mul)
      return false;
    for (unsigned I = 0; I < 2; ++I) {
      for (unsigned J = 0; J < 2; ++J) {
        uint64_t K = 0;
        if (!isComplementaryPair(M1->getOperand(I), M2->getOperand(J), At, DL,
                                 K, Depth + 2))
          continue;
        Value *A = M1->getOperand(1 - I);
        Value *B = M2->getOperand(1 - J);
        APInt AMax(A->getType()->getIntegerBitWidth(), 0);
        APInt BMax(B->getType()->getIntegerBitWidth(), 0);
        if (!computeUnsignedUpperBound(A, At, DL, AMax, Depth + 2) ||
            !computeUnsignedUpperBound(B, At, DL, BMax, Depth + 2))
          continue;
        if (AMax.getActiveBits() > Width || BMax.getActiveBits() > Width) continue;
        APInt AB = AMax.zextOrTrunc(Width);
        APInt BB = BMax.zextOrTrunc(Width);
        APInt MaxData = AB.ugt(BB) ? AB : BB;
        bool Ovf1 = false, Ovf2 = false;
        APInt Prod = MaxData.umul_ov(APInt(Width, K), Ovf1);
        if (Ovf1) continue;
        APInt Total = Prod.uadd_ov(Extra, Ovf2);
        if (Ovf2) continue;
        OutBound = Total;
        return true;
      }
    }
    return false;
  };
  Value *L = Add->getOperand(0), *R = Add->getOperand(1);
  if (checkTwoMuls(L, R, APInt(Width, 0))) return true;
  if (auto *LA = dyn_cast<BinaryOperator>(stripPreservingCasts(L, At, DL, Depth + 1));
      LA && LA->getOpcode() == Instruction::Add) {
    if (auto *C = dyn_cast<ConstantInt>(LA->getOperand(1)))
      if (checkTwoMuls(LA->getOperand(0), R, C->getValue().zextOrTrunc(Width))) return true;
    if (auto *C = dyn_cast<ConstantInt>(LA->getOperand(0)))
      if (checkTwoMuls(LA->getOperand(1), R, C->getValue().zextOrTrunc(Width))) return true;
  }
  if (auto *RA = dyn_cast<BinaryOperator>(stripPreservingCasts(R, At, DL, Depth + 1));
      RA && RA->getOpcode() == Instruction::Add) {
    if (auto *C = dyn_cast<ConstantInt>(RA->getOperand(1)))
      if (checkTwoMuls(L, RA->getOperand(0), C->getValue().zextOrTrunc(Width))) return true;
    if (auto *C = dyn_cast<ConstantInt>(RA->getOperand(0)))
      if (checkTwoMuls(L, RA->getOperand(1), C->getValue().zextOrTrunc(Width))) return true;
  }
  if (auto *C = dyn_cast<ConstantInt>(R)) {
    if (auto *LA = dyn_cast<BinaryOperator>(stripPreservingCasts(L, At, DL, Depth + 1));
        LA && LA->getOpcode() == Instruction::Add)
      if (checkTwoMuls(LA->getOperand(0), LA->getOperand(1), C->getValue().zextOrTrunc(Width)))
        return true;
  }
  if (auto *C = dyn_cast<ConstantInt>(L)) {
    if (auto *RA = dyn_cast<BinaryOperator>(stripPreservingCasts(R, At, DL, Depth + 1));
        RA && RA->getOpcode() == Instruction::Add)
      if (checkTwoMuls(RA->getOperand(0), RA->getOperand(1), C->getValue().zextOrTrunc(Width)))
        return true;
  }
  return false;
}

bool computeUnsignedUpperBound(Value *V, Instruction *At,
                               const DataLayout &DL, APInt &Maximum,
                               unsigned Depth) {
  auto *Ty = V ? dyn_cast<IntegerType>(V->getType()) : nullptr;
  if (!Ty || Depth > 24) return false;
  const unsigned Width = Ty->getBitWidth();
  if (auto *CI = dyn_cast<ConstantInt>(V)) {
    Maximum = CI->getValue();
    return true;
  }

  bool HaveStructuralBound = false;
  APInt StructuralBound(Width, 0);
  if (auto *ZExt = dyn_cast<ZExtInst>(V)) {
    APInt SourceMax(ZExt->getSrcTy()->getIntegerBitWidth(), 0);
    if (computeUnsignedUpperBound(ZExt->getOperand(0), At, DL, SourceMax,
                                  Depth + 1)) {
      StructuralBound = SourceMax.zext(Width);
      HaveStructuralBound = true;
    }
  } else if (auto *Trunc = dyn_cast<TruncInst>(V)) {
    APInt SourceMax(Trunc->getSrcTy()->getIntegerBitWidth(), 0);
    if (computeUnsignedUpperBound(Trunc->getOperand(0), At, DL, SourceMax,
                                  Depth + 1)) {
      StructuralBound = SourceMax.getActiveBits() <= Width
                            ? SourceMax.zextOrTrunc(Width)
                            : APInt::getMaxValue(Width);
      HaveStructuralBound = true;
    }
  } else if (auto *SI = dyn_cast<SelectInst>(V)) {
    APInt TrueMax(Width, 0), FalseMax(Width, 0);
    if (computeUnsignedUpperBound(SI->getTrueValue(), At, DL, TrueMax,
                                  Depth + 1) &&
        computeUnsignedUpperBound(SI->getFalseValue(), At, DL, FalseMax,
                                  Depth + 1)) {
      StructuralBound = TrueMax.ugt(FalseMax) ? TrueMax : FalseMax;
      HaveStructuralBound = true;
    }
  } else if (auto *CI = dyn_cast<CallInst>(V);
             CI && CI->getCalledFunction() &&
             CI->getCalledFunction()->getIntrinsicID() == Intrinsic::umin &&
             CI->arg_size() == 2) {
    APInt LHSMax(Width, 0), RHSMax(Width, 0);
    if (computeUnsignedUpperBound(CI->getArgOperand(0), At, DL, LHSMax,
                                  Depth + 1) &&
        computeUnsignedUpperBound(CI->getArgOperand(1), At, DL, RHSMax,
                                  Depth + 1)) {
      StructuralBound = LHSMax.ult(RHSMax) ? LHSMax : RHSMax;
      HaveStructuralBound = true;
    }
  } else if (auto *BO = dyn_cast<BinaryOperator>(V)) {
    auto *RHSConstant = dyn_cast<ConstantInt>(BO->getOperand(1));
    if (BO->getOpcode() == Instruction::And && RHSConstant) {
      StructuralBound = RHSConstant->getValue();
      APInt LHSMax(Width, 0);
      if (computeUnsignedUpperBound(BO->getOperand(0), At, DL, LHSMax,
                                    Depth + 1) &&
          LHSMax.ult(StructuralBound))
        StructuralBound = LHSMax;
      HaveStructuralBound = true;
    } else if (BO->getOpcode() == Instruction::LShr && RHSConstant &&
               RHSConstant->getZExtValue() < Width) {
      APInt LHSMax(Width, 0);
      if (computeUnsignedUpperBound(BO->getOperand(0), At, DL, LHSMax,
                                    Depth + 1)) {
        StructuralBound = LHSMax.lshr(
            static_cast<unsigned>(RHSConstant->getZExtValue()));
        HaveStructuralBound = true;
      }
    } else if (BO->getOpcode() == Instruction::Shl && RHSConstant &&
               RHSConstant->getZExtValue() < Width) {
      APInt LHSMax(Width, 0);
      const unsigned Shift = static_cast<unsigned>(RHSConstant->getZExtValue());
      if (computeUnsignedUpperBound(BO->getOperand(0), At, DL, LHSMax,
                                    Depth + 1) &&
          LHSMax.getActiveBits() + Shift <= Width) {
        StructuralBound = LHSMax.shl(Shift);
        HaveStructuralBound = true;
      }
    } else {
      APInt LHSMax(Width, 0), RHSMax(Width, 0);
      const bool HaveLHS = computeUnsignedUpperBound(
          BO->getOperand(0), At, DL, LHSMax, Depth + 1);
      const bool HaveRHS = computeUnsignedUpperBound(
          BO->getOperand(1), At, DL, RHSMax, Depth + 1);
      bool Overflow = false;
      if (HaveLHS && HaveRHS && BO->getOpcode() == Instruction::Add) {
        StructuralBound = LHSMax.uadd_ov(RHSMax, Overflow);
        HaveStructuralBound = !Overflow;
        APInt BlendBound(Width, 0);
        if (tryComplementaryBlendBound(BO, At, DL, BlendBound, Depth) &&
            (!HaveStructuralBound || BlendBound.ult(StructuralBound))) {
          StructuralBound = BlendBound;
          HaveStructuralBound = true;
        }
      } else if (HaveLHS && HaveRHS &&
                 BO->getOpcode() == Instruction::Mul) {
        StructuralBound = LHSMax.umul_ov(RHSMax, Overflow);
        HaveStructuralBound = !Overflow;
      } else if (HaveLHS && BO->getOpcode() == Instruction::Sub &&
                 BO->hasNoUnsignedWrap()) {
        StructuralBound = LHSMax;
        HaveStructuralBound = true;
      } else if (HaveLHS && RHSConstant &&
                 BO->getOpcode() == Instruction::UDiv &&
                 !RHSConstant->isZero()) {
        StructuralBound = LHSMax.udiv(RHSConstant->getValue());
        HaveStructuralBound = true;
      } else if (auto *LHSConstant =
                     dyn_cast<ConstantInt>(BO->getOperand(0));
                 LHSConstant && HaveRHS &&
                 BO->getOpcode() == Instruction::Sub &&
                 RHSMax.ule(LHSConstant->getValue())) {
        StructuralBound = LHSConstant->getValue();
        HaveStructuralBound = true;
      } else if (HaveLHS && HaveRHS &&
                 (BO->getOpcode() == Instruction::Or ||
                  BO->getOpcode() == Instruction::Xor)) {
        const unsigned LBits = LHSMax.getActiveBits();
        const unsigned RBits = RHSMax.getActiveBits();
        const unsigned Bits = LBits > RBits ? LBits : RBits;
        StructuralBound = Bits ? APInt::getLowBitsSet(Width, Bits)
                               : APInt(Width, 0);
        HaveStructuralBound = true;
      }
    }
  } else if (Width <= 16) {
    // Keep the ordinary type bound for leaves such as arguments and PHIs.
    // For arithmetic nodes above, propagate operand ranges first so a
    // proven i16 chain does not lose its tighter bound at each operation.
    StructuralBound = APInt::getMaxValue(Width);
    HaveStructuralBound = true;
  }

  KnownBits Bits = computeKnownBits(V, DL, nullptr, At);
  APInt KnownMax = Bits.getMaxValue();
  if (HaveStructuralBound) {
    Maximum = KnownMax.ult(StructuralBound) ? KnownMax : StructuralBound;
    return true;
  }
  Maximum = KnownMax;
  return true;
}

bool provenUnsignedDiv255(Value *V, Instruction *At, const DataLayout &DL,
                          APInt &Maximum) {
  // The byte-split identity below is exact through 130177: for
  // X = 256*H + L, floor(X/255) = H + floor((H+L)/255), and at this bound
  // H+L <= 763, so the correction is at most two.
  return V && V->getType()->isIntegerTy(32) &&
         computeUnsignedUpperBound(V, At, DL, Maximum) &&
         Maximum.ule(APInt(32, 130177));
}

Value *buildExactDiv255(Value *X, IRBuilder<> &B, bool UseByteSplit,
                        const DataLayout &DL, Instruction *At,
                        uint64_t &FoldedAdd) {
  Type *I32 = Type::getInt32Ty(B.getContext());
  if (UseByteSplit) {
    // X = 256*H + L = 255*H + (H+L). For X <= 130177,
    // H+L <= 763, so two unsigned threshold corrections are sufficient.
    Value *H = B.CreateLShr(X, ConstantInt::get(I32, 8),
                            "kwfex.div255.high");
    Value *L = B.CreateAnd(X, ConstantInt::get(I32, 255),
                           "kwfex.div255.low");
    Value *R = B.CreateAdd(H, L, "kwfex.div255.remainder");
    cast<BinaryOperator>(R)->setHasNoUnsignedWrap();
    Value *AtLeast255 = B.CreateICmpUGE(R, ConstantInt::get(I32, 255),
                                        "kwfex.div255.ge255");
    Value *AtLeast510 = B.CreateICmpUGE(R, ConstantInt::get(I32, 510),
                                        "kwfex.div255.ge510");
    Value *C1 = B.CreateZExt(AtLeast255, I32, "kwfex.div255.c1");
    Value *C2 = B.CreateZExt(AtLeast510, I32, "kwfex.div255.c2");
    Value *Q1 = B.CreateAdd(H, C1, "kwfex.div255.q1");
    cast<BinaryOperator>(Q1)->setHasNoUnsignedWrap();
    Value *Q = B.CreateAdd(Q1, C2, "kwfex.div255.q");
    cast<BinaryOperator>(Q)->setHasNoUnsignedWrap();
    return Q;
  }

  // If 0 <= X <= 65535, q = floor(X / 255) equals
  // floor((X + 1 + ((X + 1) >> 8)) / 256). Both additions fit in i32
  // (the largest intermediate is 65792), so these NUW flags follow from
  // the range proof performed by GuestVaNarrowDiv255Pass.
  // Fold (Base + C) + 1 -> Base + (C + 1) directly (e.g. (prod + 127) + 1 -> prod + 128)
  // so kwfex-narrow-u16-chain emits 1 i16x8.add instead of 2 with zero pre-LV instcombine!
  Value *T = nullptr;
  if (auto *Add = dyn_cast<BinaryOperator>(X);
      Add && Add->getOpcode() == Instruction::Add) {
    Value *Base = nullptr;
    ConstantInt *C = nullptr;
    if (auto *C1 = dyn_cast<ConstantInt>(Add->getOperand(1))) {
      Base = Add->getOperand(0); C = C1;
    } else if (auto *C0 = dyn_cast<ConstantInt>(Add->getOperand(0))) {
      Base = Add->getOperand(1); C = C0;
    }
    if (Base && C && C->getValue().ult(APInt(32, 65535))) {
      APInt BaseMax(32, 0);
      if (computeUnsignedUpperBound(Base, At, DL, BaseMax) &&
          BaseMax.ule(APInt(32, 65535))) {
        T = B.CreateAdd(Base, ConstantInt::get(I32, C->getZExtValue() + 1),
                        "kwfex.div255.t");
        cast<BinaryOperator>(T)->setHasNoUnsignedWrap();
        ++FoldedAdd;
      }
    }
  }
  if (!T) {
    // Also fold `(A + C) + B + 1 -> (A + B) + (C + 1)` (common in Wine blends:
    // `(src * ca + 127) + dst * (255 - ca) + 1 -> (src * ca + dst * (255 - ca)) + 128`).
    if (auto *Outer = dyn_cast<BinaryOperator>(X);
        Outer && Outer->getOpcode() == Instruction::Add) {
      auto tryFoldInner = [&](Value *InnerV, Value *OtherV) -> bool {
        auto *Inner = dyn_cast<BinaryOperator>(InnerV);
        if (!Inner || Inner->getOpcode() != Instruction::Add) return false;
        Value *Base = nullptr; ConstantInt *C = nullptr;
        if (auto *C1 = dyn_cast<ConstantInt>(Inner->getOperand(1))) {
          Base = Inner->getOperand(0); C = C1;
        } else if (auto *C0 = dyn_cast<ConstantInt>(Inner->getOperand(0))) {
          Base = Inner->getOperand(1); C = C0;
        }
        if (!Base || !C || C->getValue().uge(APInt(32, 65535))) return false;
        APInt OuterMax(32, 0), BaseMax(32, 0), OtherMax(32, 0);
        if (!computeUnsignedUpperBound(X, At, DL, OuterMax) ||
            OuterMax.uge(APInt(32, 65535)) ||
            !computeUnsignedUpperBound(Base, At, DL, BaseMax) ||
            !computeUnsignedUpperBound(OtherV, At, DL, OtherMax))
          return false;
        bool O1 = false, O2 = false;
        APInt InnerSum = BaseMax.uadd_ov(C->getValue(), O1);
        if (O1) return false;
        InnerSum.uadd_ov(OtherMax, O2);
        if (O2) return false;
        Value *Sum = B.CreateAdd(Base, OtherV, "kwfex.div255.sum");
        cast<BinaryOperator>(Sum)->setHasNoUnsignedWrap();
        T = B.CreateAdd(Sum, ConstantInt::get(I32, C->getZExtValue() + 1),
                        "kwfex.div255.t");
        cast<BinaryOperator>(T)->setHasNoUnsignedWrap();
        ++FoldedAdd;
        return true;
      };
      if (!tryFoldInner(Outer->getOperand(0), Outer->getOperand(1)))
        tryFoldInner(Outer->getOperand(1), Outer->getOperand(0));
    }
  }
  if (!T) {
    T = B.CreateAdd(X, ConstantInt::get(I32, 1),
                    "kwfex.div255.t");
    cast<BinaryOperator>(T)->setHasNoUnsignedWrap();
  }
  Value *S = B.CreateLShr(T, ConstantInt::get(I32, 8),
                          "kwfex.div255.s");
  Value *U = B.CreateAdd(T, S, "kwfex.div255.u");
  cast<BinaryOperator>(U)->setHasNoUnsignedWrap();
  return B.CreateLShr(U, ConstantInt::get(I32, 8), "kwfex.div255.q");
}

class GuestVaNarrowDiv255Pass
    : public PassInfoMixin<GuestVaNarrowDiv255Pass> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    uint64_t RewrittenUDiv = 0, RewrittenMagic32 = 0, RewrittenMagic64 = 0;
    uint64_t RejectedRange = 0, FoldedAdd = 0;
    const DataLayout &DL = M.getDataLayout();
    for (Function &F : M) {
      if (F.isDeclaration()) continue;
      SmallVector<Instruction *, 32> Candidates;
      SmallVector<Instruction *, 16> DeadAdds;
      for (Instruction &I : instructions(F)) Candidates.push_back(&I);
      for (Instruction *I : Candidates) {
        if (!I->getParent()) continue;
        Value *Numerator = nullptr;
        StringRef Pattern;
        if (auto *Div = dyn_cast<BinaryOperator>(I)) {
          auto *Denominator = dyn_cast<ConstantInt>(Div->getOperand(1));
          if (Div->getOpcode() == Instruction::UDiv &&
              Div->getType()->isIntegerTy(32) && Denominator &&
              Denominator->equalsInt(255)) {
            Numerator = Div->getOperand(0);
            Pattern = "udiv";
          }
        }
        if (!Numerator && !matchMagicDiv255Root(I, Numerator, Pattern))
          continue;

        APInt Maximum(32, 0);
        if (!provenUnsignedDiv255(Numerator, I, DL, Maximum)) {
          ++RejectedRange;
          errs() << "KWFEX_NARROW_DIV255_SKIP fn=" << F.getName()
                 << " pattern=" << Pattern
                 << " reason=range_not_proven_exact_div255 max=";
          Maximum.print(errs(), false);
          errs() << "\n";
          continue;
        }

        IRBuilder<> B(I);
        const bool UseByteSplit = Maximum.ugt(APInt(32, 65535));
        Instruction *MaybeDeadAdd = dyn_cast<BinaryOperator>(Numerator);
        Value *Quotient = buildExactDiv255(Numerator, B, UseByteSplit, DL, I, FoldedAdd);
        I->replaceAllUsesWith(Quotient);
        I->eraseFromParent();
        if (MaybeDeadAdd && MaybeDeadAdd->use_empty())
          DeadAdds.push_back(MaybeDeadAdd);
        if (Pattern == "udiv") ++RewrittenUDiv;
        else if (Pattern == "magic_i32") ++RewrittenMagic32;
        else if (Pattern == "magic_i64") ++RewrittenMagic64;
        errs() << "KWFEX_NARROW_DIV255_REWRITE fn=" << F.getName()
               << " pattern=" << Pattern << " proven_max=";
        Maximum.print(errs(), false);
        if (UseByteSplit) errs() << " algorithm=byte_split";
        errs() << "\n";
      }
      for (Instruction *Dead : DeadAdds) {
        if (Dead->getParent() && Dead->use_empty())
          Dead->eraseFromParent();
      }
    }
    errs() << "KWFEX_NARROW_DIV255_SUMMARY udiv=" << RewrittenUDiv
           << " magic_i32=" << RewrittenMagic32
           << " magic_i64=" << RewrittenMagic64
           << " folded_add=" << FoldedAdd
           << " rejected_range=" << RejectedRange << "\n";
    return RewrittenUDiv || RewrittenMagic32 || RewrittenMagic64
               ? PreservedAnalyses::none()
               : PreservedAnalyses::all();
  }
};

class GuestVaNarrowU16ChainPass
    : public PassInfoMixin<GuestVaNarrowU16ChainPass> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    uint64_t Rewritten = 0;
    uint64_t RangeRejected = 0;
    uint64_t MulRewritten = 0;
    uint64_t AddRewritten = 0;
    uint64_t SubRewritten = 0;
    uint64_t ShiftRewritten = 0;
    uint64_t ShlRewritten = 0;
    uint64_t DivRewritten = 0;
    uint64_t AndRewritten = 0;
    uint64_t OrRewritten = 0;
    uint64_t SelectRewritten = 0;
    uint64_t UMinRewritten = 0;
    const DataLayout &DL = M.getDataLayout();

    for (Function &F : M) {
      if (F.isDeclaration()) continue;
      SmallVector<Instruction *, 64> Candidates;
      for (Instruction &I : instructions(F)) {
        auto *BO = dyn_cast<BinaryOperator>(&I);
        if (BO && BO->getType()->isIntegerTy(32) &&
            (BO->getOpcode() == Instruction::Add ||
             BO->getOpcode() == Instruction::Sub ||
             BO->getOpcode() == Instruction::Mul ||
             BO->getOpcode() == Instruction::LShr ||
             BO->getOpcode() == Instruction::Shl ||
             BO->getOpcode() == Instruction::UDiv ||
             BO->getOpcode() == Instruction::And ||
             BO->getOpcode() == Instruction::Or)) {
          Candidates.push_back(BO);
          continue;
        }
        if (auto *SI = dyn_cast<SelectInst>(&I);
            SI && SI->getType()->isIntegerTy(32)) {
          Candidates.push_back(SI);
          continue;
        }
        auto *Call = dyn_cast<CallInst>(&I);
        Function *Callee = Call ? Call->getCalledFunction() : nullptr;
        if (Call && Call->getType()->isIntegerTy(32) && Callee &&
            Callee->getName() == "llvm.umin.i32" && Call->arg_size() == 2)
          Candidates.push_back(Call);
      }

      for (Instruction *I : Candidates) {
        if (!I->getParent()) continue;

        enum class NarrowKind { Add, Sub, Mul, LShr, Shl, UDiv, And, Or, Select, UMin };
        NarrowKind Kind = NarrowKind::Add;
        Value *LHS = nullptr;
        Value *RHS = nullptr;
        Value *Condition = nullptr;
        if (auto *BO = dyn_cast<BinaryOperator>(I)) {
          LHS = BO->getOperand(0);
          RHS = BO->getOperand(1);
          switch (BO->getOpcode()) {
          case Instruction::Add: Kind = NarrowKind::Add; break;
          case Instruction::Sub: Kind = NarrowKind::Sub; break;
          case Instruction::Mul: Kind = NarrowKind::Mul; break;
          case Instruction::LShr: Kind = NarrowKind::LShr; break;
          case Instruction::Shl: Kind = NarrowKind::Shl; break;
          case Instruction::UDiv: Kind = NarrowKind::UDiv; break;
          case Instruction::And: Kind = NarrowKind::And; break;
          case Instruction::Or: Kind = NarrowKind::Or; break;
          default: llvm_unreachable("unexpected u16 chain binary operation");
          }
        } else if (auto *SI = dyn_cast<SelectInst>(I)) {
          Kind = NarrowKind::Select;
          LHS = SI->getTrueValue();
          RHS = SI->getFalseValue();
          Condition = SI->getCondition();
        } else {
          auto *Call = cast<CallInst>(I);
          Kind = NarrowKind::UMin;
          LHS = Call->getArgOperand(0);
          RHS = Call->getArgOperand(1);
        }

        // Every narrowed result is zero-extended back to the original i32
        // type.  Except for an AND with a <=16-bit constant mask, both
        // operands must independently fit u16; result-only bounds are not
        // enough (e.g. truncating a wide operand before umin changes it).
        APInt ResultMax(32, 0), LHSMax(32, 0), RHSMax(32, 0);
        bool RangeProven = false;
        if (Kind == NarrowKind::UMin) {
          RangeProven = computeUnsignedUpperBound(LHS, I, DL, LHSMax) &&
                        computeUnsignedUpperBound(RHS, I, DL, RHSMax) &&
                        LHSMax.ule(APInt(32, 65535)) &&
                        RHSMax.ule(APInt(32, 65535));
          if (RangeProven)
            ResultMax = LHSMax.ugt(RHSMax) ? RHSMax : LHSMax;
        } else {
          RangeProven = computeUnsignedUpperBound(I, I, DL, ResultMax);
          if (Kind == NarrowKind::And) {
            auto *Mask = dyn_cast<ConstantInt>(RHS);
            RangeProven = RangeProven && Mask &&
                          Mask->getValue().ule(APInt(32, 65535));
            if (RangeProven) ResultMax = Mask->getValue();
          } else {
            RangeProven = RangeProven &&
                          computeUnsignedUpperBound(LHS, I, DL, LHSMax) &&
                          computeUnsignedUpperBound(RHS, I, DL, RHSMax) &&
                          LHSMax.ule(APInt(32, 65535)) &&
                          RHSMax.ule(APInt(32, 65535));
          }
        }

        if (Kind == NarrowKind::LShr) {
          auto *Shift = dyn_cast<ConstantInt>(RHS);
          RangeProven = RangeProven && Shift && Shift->getZExtValue() < 16;
        }
        if (Kind == NarrowKind::Shl) {
          auto *Shift = dyn_cast<ConstantInt>(RHS);
          RangeProven = RangeProven && Shift && Shift->getZExtValue() < 16 &&
                        LHSMax.getActiveBits() + Shift->getZExtValue() <= 16;
        }
        if (Kind == NarrowKind::UDiv) {
          auto *Divisor = dyn_cast<ConstantInt>(RHS);
          RangeProven = RangeProven && Divisor && !Divisor->isZero() &&
                        Divisor->getValue().ule(APInt(32, 65535));
        }
        if (Kind == NarrowKind::Sub) {
          auto *Sub = cast<BinaryOperator>(I);
          auto *ConstantLHS = dyn_cast<ConstantInt>(LHS);
          const bool NoUnderflow =
              Sub->hasNoUnsignedWrap() ||
              (ConstantLHS && RHSMax.ule(ConstantLHS->getValue()));
          RangeProven = RangeProven && NoUnderflow;
        }
        if (!RangeProven || ResultMax.ugt(APInt(32, 65535))) {
          ++RangeRejected;
          continue;
        }

        IRBuilder<> B(I);
        B.SetCurrentDebugLocation(I->getDebugLoc());
        Type *I16 = Type::getInt16Ty(M.getContext());
        Type *I32 = Type::getInt32Ty(M.getContext());
        Value *LHS16 = B.CreateTrunc(LHS, I16, "kwfex.u16chain.lhs");
        Value *NarrowValue = nullptr;
        StringRef OpName;
        switch (Kind) {
        case NarrowKind::Add:
        case NarrowKind::Sub:
        case NarrowKind::Mul: {
          Value *RHS16 = B.CreateTrunc(RHS, I16, "kwfex.u16chain.rhs");
          BinaryOperator *NarrowBO = nullptr;
          if (Kind == NarrowKind::Add) {
            OpName = "add";
            NarrowValue = B.CreateAdd(LHS16, RHS16,
                                      "kwfex.u16chain.value");
            NarrowBO = dyn_cast<BinaryOperator>(NarrowValue);
          } else if (Kind == NarrowKind::Sub) {
            OpName = "sub";
            NarrowValue = B.CreateSub(LHS16, RHS16,
                                      "kwfex.u16chain.value");
            NarrowBO = dyn_cast<BinaryOperator>(NarrowValue);
          } else {
            OpName = "mul";
            NarrowValue = B.CreateMul(LHS16, RHS16,
                                      "kwfex.u16chain.value");
            NarrowBO = dyn_cast<BinaryOperator>(NarrowValue);
          }
          if (NarrowBO) NarrowBO->setHasNoUnsignedWrap();
          break;
        }
        case NarrowKind::LShr: {
          auto *Shift = cast<ConstantInt>(RHS);
          OpName = "lshr";
          NarrowValue = B.CreateLShr(
              LHS16, ConstantInt::get(I16, Shift->getZExtValue()),
              "kwfex.u16chain.value");
          break;
        }
        case NarrowKind::Shl: {
          auto *Shift = cast<ConstantInt>(RHS);
          OpName = "shl";
          NarrowValue = B.CreateShl(
              LHS16, ConstantInt::get(I16, Shift->getZExtValue()),
              "kwfex.u16chain.value", /*HasNUW=*/true);
          break;
        }
        case NarrowKind::UDiv:
          OpName = "udiv";
          NarrowValue = B.CreateUDiv(
              LHS16, B.CreateTrunc(RHS, I16, "kwfex.u16chain.divisor"),
              "kwfex.u16chain.value");
          break;
        case NarrowKind::And:
          OpName = "and";
          NarrowValue = B.CreateAnd(
              LHS16, B.CreateTrunc(RHS, I16, "kwfex.u16chain.mask"),
              "kwfex.u16chain.value");
          break;
        case NarrowKind::Or:
          OpName = "or";
          NarrowValue = B.CreateOr(
              LHS16, B.CreateTrunc(RHS, I16, "kwfex.u16chain.rhs"),
              "kwfex.u16chain.value");
          break;
        case NarrowKind::Select:
          OpName = "select";
          NarrowValue = B.CreateSelect(
              Condition, LHS16,
              B.CreateTrunc(RHS, I16, "kwfex.u16chain.rhs"),
              "kwfex.u16chain.value");
          break;
        case NarrowKind::UMin: {
          OpName = "umin";
          Value *RHS16 = B.CreateTrunc(RHS, I16, "kwfex.u16chain.rhs");
          Value *TakeLHS = B.CreateICmpULT(LHS16, RHS16,
                                           "kwfex.u16chain.umin.cmp");
          NarrowValue = B.CreateSelect(TakeLHS, LHS16, RHS16,
                                       "kwfex.u16chain.value");
          break;
        }
        }
        Value *WideValue = B.CreateZExt(NarrowValue, I32,
                                        "kwfex.u16chain.wide");
        I->replaceAllUsesWith(WideValue);
        I->eraseFromParent();
        ++Rewritten;
        switch (Kind) {
        case NarrowKind::Add: ++AddRewritten; break;
        case NarrowKind::Sub: ++SubRewritten; break;
        case NarrowKind::Mul: ++MulRewritten; break;
        case NarrowKind::LShr: ++ShiftRewritten; break;
        case NarrowKind::Shl: ++ShlRewritten; break;
        case NarrowKind::UDiv: ++DivRewritten; break;
        case NarrowKind::And: ++AndRewritten; break;
        case NarrowKind::Or: ++OrRewritten; break;
        case NarrowKind::Select: ++SelectRewritten; break;
        case NarrowKind::UMin: ++UMinRewritten; break;
        }

        errs() << "KWFEX_NARROW_U16_CHAIN_REWRITE fn=" << F.getName()
               << " op=" << OpName << " result_max=";
        ResultMax.print(errs(), false);
        errs() << "\n";
      }
    }

    errs() << "KWFEX_NARROW_U16_CHAIN_SUMMARY rewritten=" << Rewritten
           << " mul=" << MulRewritten << " add=" << AddRewritten
           << " sub=" << SubRewritten << " lshr=" << ShiftRewritten
           << " shl=" << ShlRewritten << " udiv=" << DivRewritten
           << " and=" << AndRewritten << " or=" << OrRewritten
           << " select=" << SelectRewritten << " umin=" << UMinRewritten
           << " range_rejected=" << RangeRejected << "\n";
    return Rewritten ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }
};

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

unsigned guestAtomicBits(Type *Ty, const Instruction *I) {
  auto *IntTy = dyn_cast<IntegerType>(Ty);
  if (!IntTy || (IntTy->getBitWidth() != 32 && IntTy->getBitWidth() != 64))
    reject(I, "UNSUPPORTED_GUEST_ATOMIC_WIDTH");
  return IntTy->getBitWidth();
}

std::string guestAtomicImportName(StringRef Operation, unsigned Bits) {
  return "atomic_" + Operation.str() + "_u" + std::to_string(Bits);
}

StringRef guestAtomicRmwOperation(AtomicRMWInst::BinOp Op) {
  switch (Op) {
  case AtomicRMWInst::Add: return "rmw_add";
  case AtomicRMWInst::Sub: return "rmw_sub";
  case AtomicRMWInst::And: return "rmw_and";
  case AtomicRMWInst::Or: return "rmw_or";
  case AtomicRMWInst::Xor: return "rmw_xor";
  case AtomicRMWInst::Xchg: return "rmw_xchg";
  default: return {};
  }
}

std::string rawBackingLoadName(unsigned Bits) {
  if (Bits == 8) return "__kwfex_backing_raw_load_u8";
  if (Bits == 16) return "__kwfex_backing_raw_load_u16";
  if (Bits == 32) return "__kwfex_backing_raw_load_u32";
  if (Bits == 64) return "__kwfex_backing_raw_load_u64";
  if (Bits == 128) return "__kwfex_backing_raw_load_v128";
  return {};
}

std::string rawBackingStoreName(unsigned Bits) {
  if (Bits == 8) return "__kwfex_backing_raw_store_u8";
  if (Bits == 16) return "__kwfex_backing_raw_store_u16";
  if (Bits == 32) return "__kwfex_backing_raw_store_u32";
  if (Bits == 64) return "__kwfex_backing_raw_store_u64";
  if (Bits == 128) return "__kwfex_backing_raw_store_v128";
  return {};
}

StringRef backingImportName(StringRef Symbol) {
  constexpr StringLiteral Prefix("__kwfex_backing_raw_");
  return Symbol.consume_front(Prefix) ? Symbol : StringRef();
}

std::string valueLabel(const Value *V) {
  return V->hasName() ? V->getName().str() : "<unnamed>";
}

unsigned guestValueBits(Type *T, const DataLayout &DL, const Instruction *I,
                        bool AllowBackingVector = false) {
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
    const uint64_t VectorBits = LaneBits.isScalable()
                                    ? 0
                                    : VT->getNumElements() * LaneBits.getFixedValue();
    const bool IsSupportedBackingVector = AllowBackingVector &&
        (VectorBits == 64 ||
         (VectorBits >= 128 && VectorBits % 128 == 0));
    if (LaneBits.isScalable() ||
        (VectorBits != 128 && !IsSupportedBackingVector))
      reject(I, "UNSUPPORTED_GUEST_VECTOR_WIDTH");
    Type *LaneTy = VT->getElementType();
    if (!LaneTy->isIntegerTy(8) && !LaneTy->isIntegerTy(16) &&
        !LaneTy->isIntegerTy(32) && !LaneTy->isIntegerTy(64) &&
        !LaneTy->isFloatTy() && !LaneTy->isDoubleTy())
      reject(I, "UNSUPPORTED_GUEST_VECTOR_ELEMENT_TYPE");
    return static_cast<unsigned>(VectorBits);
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
  uint64_t BackingLoads = 0, BackingStores = 0;
  uint64_t BackingV128Loads = 0, BackingV128Stores = 0;
  uint64_t BackingV64VectorLoads = 0, BackingV64VectorStores = 0;
  uint64_t BackingBulkCopies = 0, BackingBulkFills = 0;
  uint64_t GEPs = 0, Phis = 0, Selects = 0, Casts = 0, Calls = 0, Nested = 0;
  auto ModuleFlagCount = [&M](StringRef Name) -> uint64_t {
    auto *CAM = dyn_cast_or_null<ConstantAsMetadata>(M.getModuleFlag(Name));
    auto *CI = CAM ? dyn_cast<ConstantInt>(CAM->getValue()) : nullptr;
    return CI ? CI->getZExtValue() : 0;
  };
  const uint64_t AutoHoisted = ModuleFlagCount("kwfex.guestva.auto_hoist.loops");
  const uint64_t AutoWriteLoops = ModuleFlagCount("kwfex.guestva.auto_hoist.write_loops");
  const uint64_t AutoRwLoops = ModuleFlagCount("kwfex.guestva.auto_hoist.rw_loops");
  std::ostringstream O;
  O << "{\n  \"schema\":\"kwfex.guestva-provenance.v1\",\n"
    << "  \"target_triple\":\"" << jsonEscape(M.getTargetTriple().str()) << "\",\n"
    << "  \"guest_address_space\":1,\n  \"guest_address_space_1_present\":"
    << (moduleUsesGuestAddressSpace1(M) ? "true" : "false")
    << ",\n  \"guest_pointer_bits\":"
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
      << ",\"backing_raw_loads\":" << F.BackingLoads
      << ",\"backing_raw_stores\":" << F.BackingStores
      << ",\"backing_raw_v128_loads\":" << F.BackingV128Loads
      << ",\"backing_raw_v128_stores\":" << F.BackingV128Stores
      << ",\"backing_raw_v64_vector_loads\":" << F.BackingV64VectorLoads
      << ",\"backing_raw_v64_vector_stores\":" << F.BackingV64VectorStores
      << ",\"backing_raw_memory_copies\":" << F.BackingBulkCopies
      << ",\"backing_raw_memory_fills\":" << F.BackingBulkFills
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
    BackingLoads += F.BackingLoads;
    BackingStores += F.BackingStores;
    BackingV128Loads += F.BackingV128Loads;
    BackingV128Stores += F.BackingV128Stores;
    BackingV64VectorLoads += F.BackingV64VectorLoads;
    BackingV64VectorStores += F.BackingV64VectorStores;
    BackingBulkCopies += F.BackingBulkCopies;
    BackingBulkFills += F.BackingBulkFills;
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
    << ",\"backing_raw_loads\":" << BackingLoads
    << ",\"backing_raw_stores\":" << BackingStores
    << ",\"backing_raw_v128_loads\":" << BackingV128Loads
    << ",\"backing_raw_v128_stores\":" << BackingV128Stores
    << ",\"backing_raw_v64_vector_loads\":" << BackingV64VectorLoads
    << ",\"backing_raw_v64_vector_stores\":" << BackingV64VectorStores
    << ",\"backing_raw_memory_copies\":" << BackingBulkCopies
    << ",\"backing_raw_memory_fills\":" << BackingBulkFills
    << ",\"guest_geps\":" << GEPs
    << ",\"guest_phi_merges\":" << Phis
    << ",\"guest_select_merges\":" << Selects
    << ",\"guest_same_space_casts\":" << Casts
    << ",\"calls_with_guest_args\":" << Calls
    << ",\"private_loads_of_64bit_guest_pointer_fields\":" << Nested
    << ",\"auto_hoisted_loops\":" << AutoHoisted
    << ",\"auto_hoisted_write_loops\":" << AutoWriteLoops
    << ",\"auto_hoisted_rw_loops\":" << AutoRwLoops
    << ",\"auto_hoisted_guest_loads\":" << AutoRwLoops
    << ",\"auto_hoisted_guest_stores\":" << AutoHoisted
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

struct PageSliceLoop {
  Argument *Dst = nullptr;
  Argument *Src = nullptr;
  Argument *Count = nullptr;
  Value *Scalar = nullptr;
  bool ReadWrite = false;
  bool SignedIndex = false;
};

bool isI32Scalar(Value *V) {
  return V && V->getType()->isIntegerTy(32) &&
         (isa<Argument>(V) || isa<ConstantInt>(V));
}

bool matchUnrotatedPageSliceLoop(Function &F, PageSliceLoop &Out) {
  Out = PageSliceLoop{};
  if (!F.getReturnType()->isVoidTy()) return false;
  SmallVector<BasicBlock *, 8> Blocks;
  for (BasicBlock &BB : F) Blocks.push_back(&BB);
  if (Blocks.size() != 4) return false;

  BasicBlock *Header = nullptr, *Body = nullptr, *Preheader = nullptr, *Exit = nullptr;
  PHINode *IV = nullptr;
  ICmpInst *BoundCmp = nullptr;
  Argument *Count = nullptr;
  for (BasicBlock *BB : Blocks) {
    auto *Branch = dyn_cast<BranchInst>(BB->getTerminator());
    if (!Branch || !Branch->isConditional()) continue;
    auto *Cmp = dyn_cast<ICmpInst>(Branch->getCondition());
    if (!Cmp || Cmp->getPredicate() != ICmpInst::ICMP_ULT) continue;
    for (PHINode &Phi : BB->phis()) {
      Value *Other = nullptr;
      if (Cmp->getOperand(0) == &Phi) Other = Cmp->getOperand(1);
      else if (Cmp->getOperand(1) == &Phi) continue;
      if (!Other || !isa<Argument>(Other) || !Other->getType()->isIntegerTy(32)) continue;
      Header = BB;
      IV = &Phi;
      BoundCmp = Cmp;
      Count = cast<Argument>(Other);
      break;
    }
    if (Header) break;
  }
  if (!Header || !IV || !BoundCmp || !Count || IV->getType()->getIntegerBitWidth() != 32)
    return false;
  auto *HeaderBranch = cast<BranchInst>(Header->getTerminator());
  for (unsigned S = 0; S != 2; ++S) {
    BasicBlock *Succ = HeaderBranch->getSuccessor(S);
    if (Succ == Header) return false;
    auto *SuccBranch = dyn_cast<BranchInst>(Succ->getTerminator());
    if (SuccBranch && SuccBranch->isUnconditional() &&
        SuccBranch->getSuccessor(0) == Header) Body = Succ;
    else Exit = Succ;
  }
  if (!Body || !Exit || !isa<ReturnInst>(Exit->getTerminator())) return false;

  BinaryOperator *Increment = nullptr;
  for (unsigned I = 0; I < IV->getNumIncomingValues(); ++I) {
    BasicBlock *IncomingBB = IV->getIncomingBlock(I);
    Value *Incoming = IV->getIncomingValue(I);
    if (IncomingBB == Body) {
      Increment = dyn_cast<BinaryOperator>(Incoming);
      if (!Increment || Increment->getOpcode() != Instruction::Add ||
          (Increment->getOperand(0) != IV && Increment->getOperand(1) != IV)) return false;
      Value *Step = Increment->getOperand(Increment->getOperand(0) == IV ? 1 : 0);
      auto *One = dyn_cast<ConstantInt>(Step);
      if (!One || !One->isOne()) return false;
    } else {
      Preheader = IncomingBB;
      auto *Zero = dyn_cast<ConstantInt>(Incoming);
      if (!Zero || !Zero->isZero()) return false;
    }
  }
  if (!Increment || !Preheader || IV->getNumIncomingValues() != 2) return false;
  auto *PreBranch = dyn_cast<BranchInst>(Preheader->getTerminator());
  if (!PreBranch || !PreBranch->isUnconditional() || PreBranch->getSuccessor(0) != Header)
    return false;

  for (Instruction &I : *Preheader)
    if (&I != PreBranch && !isa<DbgInfoIntrinsic>(&I)) return false;
  for (Instruction &I : *Header)
    if (&I != IV && &I != BoundCmp && &I != HeaderBranch && !isa<DbgInfoIntrinsic>(&I))
      return false;
  for (Instruction &I : *Exit)
    if (!isa<ReturnInst>(&I) && !isa<DbgInfoIntrinsic>(&I)) return false;

  SmallVector<GetElementPtrInst *, 2> GuestGEPs;
  SmallVector<LoadInst *, 1> GuestLoads;
  SmallVector<StoreInst *, 1> GuestStores;
  SmallVector<BinaryOperator *, 2> BodyBinaryOps;
  SmallVector<ZExtInst *, 2> BodyZExts;
  for (Instruction &I : *Body) {
    if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
      if (GEP->getPointerAddressSpace() != 1) return false;
      GuestGEPs.push_back(GEP);
    } else if (auto *Load = dyn_cast<LoadInst>(&I)) {
      if (pointerAS(Load->getPointerOperand()) != 1 || Load->isAtomic() || Load->isVolatile() ||
          !Load->getType()->isIntegerTy(32)) return false;
      GuestLoads.push_back(Load);
    } else if (auto *Store = dyn_cast<StoreInst>(&I)) {
      if (pointerAS(Store->getPointerOperand()) != 1 || Store->isAtomic() || Store->isVolatile() ||
          !Store->getValueOperand()->getType()->isIntegerTy(32)) return false;
      GuestStores.push_back(Store);
    } else if (isa<BranchInst>(&I) || isa<DbgInfoIntrinsic>(&I) || &I == Increment) {
      continue;
    } else if (auto *Binary = dyn_cast<BinaryOperator>(&I)) BodyBinaryOps.push_back(Binary);
    else if (auto *ZExt = dyn_cast<ZExtInst>(&I)) BodyZExts.push_back(ZExt);
    else return false;
  }
  if (GuestStores.size() != 1 || (GuestLoads.size() != 0 && GuestLoads.size() != 1) ||
      GuestGEPs.size() != (GuestLoads.empty() ? 1u : 2u)) return false;

  auto MatchesIndex = [IV](GetElementPtrInst *GEP) {
    if (!GEP->getSourceElementType()->isIntegerTy(32) || GEP->getNumIndices() != 1)
      return false;
    auto *Widened = dyn_cast<ZExtInst>(GEP->getOperand(1));
    return Widened && Widened->getOperand(0) == IV &&
           Widened->getType()->isIntegerTy(64);
  };
  for (GetElementPtrInst *GEP : GuestGEPs)
    if (!MatchesIndex(GEP)) return false;

  auto *DstGEP = dyn_cast<GetElementPtrInst>(GuestStores[0]->getPointerOperand());
  auto *DstArg = DstGEP ? dyn_cast<Argument>(DstGEP->getPointerOperand()) : nullptr;
  if (!DstGEP || !DstArg || pointerAS(DstArg) != 1) return false;
  for (Argument &A : F.args()) {
    if (&A == Count || &A == DstArg) continue;
    if (A.getType()->isPointerTy() && pointerAS(&A) == 1) {
      if (Out.Src) return false;
      Out.Src = &A;
    }
  }

  Out.Dst = DstArg;
  Out.Count = Count;
  Out.ReadWrite = !GuestLoads.empty();
  Out.SignedIndex = false;
  if (!Out.ReadWrite) {
    if (!isI32Scalar(GuestStores[0]->getValueOperand())) return false;
    Out.Scalar = GuestStores[0]->getValueOperand();
    if (!BodyBinaryOps.empty()) return false;
  } else {
    if (!Out.Src || GuestLoads.size() != 1) return false;
    auto *SrcGEP = dyn_cast<GetElementPtrInst>(GuestLoads[0]->getPointerOperand());
    if (!SrcGEP || SrcGEP->getPointerOperand() != Out.Src || SrcGEP == DstGEP) return false;
    auto *Xor = dyn_cast<BinaryOperator>(GuestStores[0]->getValueOperand());
    if (!Xor || Xor->getOpcode() != Instruction::Xor || BodyBinaryOps.size() != 1 ||
        BodyBinaryOps[0] != Xor) return false;
    Value *Mask = nullptr;
    if (Xor->getOperand(0) == GuestLoads[0]) Mask = Xor->getOperand(1);
    else if (Xor->getOperand(1) == GuestLoads[0]) Mask = Xor->getOperand(0);
    if (!isI32Scalar(Mask)) return false;
    Out.Scalar = Mask;
  }
  for (GetElementPtrInst *GEP : GuestGEPs)
    if (GEP != DstGEP && (!Out.ReadWrite || GEP != cast<GetElementPtrInst>(GuestLoads[0]->getPointerOperand())))
      return false;
  for (ZExtInst *ZExt : BodyZExts) {
    if (ZExt->getOperand(0) != IV || !ZExt->getType()->isIntegerTy(64)) return false;
    bool IsGEPIndex = false;
    for (GetElementPtrInst *GEP : GuestGEPs)
      IsGEPIndex |= GEP->getNumOperands() == 2 && GEP->getOperand(1) == ZExt;
    if (!IsGEPIndex) return false;
  }
  if (DstGEP->getPointerOperand() != Out.Dst) return false;
  if (Out.ReadWrite && DstGEP->getPointerOperand() == Out.Src) return false;

  for (Argument &A : F.args()) {
    if (A.getType()->isPointerTy()) {
      if (pointerAS(&A) != 1 || (&A != Out.Dst && &A != Out.Src)) return false;
    } else if (!A.getType()->isIntegerTy(32) || &A == Out.Count || &A == Out.Scalar) {
      continue;
    } else {
      return false;
    }
  }
  if (F.arg_size() != (Out.ReadWrite ? 4u : 3u)) return false;
  return true;
}

bool isCountValue(Value *V, Argument *Count, unsigned Width) {
  if (!V || !Count) return false;
  if (V == Count && V->getType()->getIntegerBitWidth() == Width) return true;
  auto *Ext = dyn_cast<ZExtInst>(V);
  return Ext && Ext->getOperand(0) == Count &&
         Ext->getType()->isIntegerTy(Width);
}

bool isZeroGuard(Value *Condition, Argument *&Count, bool &BodyOnTrue) {
  auto *Cmp = dyn_cast<ICmpInst>(Condition);
  if (!Cmp) return false;
  if (Cmp->getPredicate() != ICmpInst::ICMP_EQ &&
      Cmp->getPredicate() != ICmpInst::ICMP_NE) return false;
  Value *Candidate = Cmp->getOperand(0);
  auto *Zero = dyn_cast<ConstantInt>(Cmp->getOperand(1));
  if (!Zero || !Zero->isZero()) {
    Candidate = Cmp->getOperand(1);
    Zero = dyn_cast<ConstantInt>(Cmp->getOperand(0));
  }
  auto *Arg = dyn_cast<Argument>(Candidate);
  if (!Zero || !Zero->isZero() || !Arg || !Arg->getType()->isIntegerTy(32))
    return false;
  Count = Arg;
  BodyOnTrue = Cmp->getPredicate() == ICmpInst::ICMP_NE;
  return true;
}

bool hasConstantByteOffset(const GetElementPtrInst *GEP, const DataLayout &DL,
                           uint64_t Expected) {
  if (GEP->getNumIndices() != 1) return false;
  const unsigned IndexBits = DL.getIndexSizeInBits(GEP->getPointerAddressSpace());
  APInt Offset(IndexBits, 0);
  return GEP->accumulateConstantOffset(DL, Offset) &&
         Offset == APInt(IndexBits, Expected);
}

bool matchRotatedPageSliceLoop(Function &F, const DataLayout &DL,
                               PageSliceLoop &Out,
                               std::string &Reason) {
  SmallVector<BasicBlock *, 8> Blocks;
  for (BasicBlock &BB : F) Blocks.push_back(&BB);
  if (Blocks.size() != 3 && Blocks.size() != 4) {
    Reason = "rotated_loop_requires_three_or_four_blocks";
    return false;
  }

  BasicBlock *Exit = nullptr;
  for (BasicBlock *BB : Blocks)
    if (isa<ReturnInst>(BB->getTerminator())) {
      if (Exit) {
        Reason = "multiple_return_blocks";
        return false;
      }
      Exit = BB;
    }
  if (!Exit || !F.getReturnType()->isVoidTy()) {
    Reason = "no_single_void_exit";
    return false;
  }

  BasicBlock *Guard = nullptr;
  BasicBlock *GuardTarget = nullptr;
  BasicBlock *Body = nullptr;
  BasicBlock *Preheader = nullptr;
  Argument *Count = nullptr;
  for (BasicBlock *BB : Blocks) {
    if (BB == Exit) continue;
    auto *Branch = dyn_cast<BranchInst>(BB->getTerminator());
    if (!Branch || !Branch->isConditional()) continue;
    Argument *GuardCount = nullptr;
    bool BodyOnTrue = false;
    if (isZeroGuard(Branch->getCondition(), GuardCount, BodyOnTrue)) {
      BasicBlock *CandidateBody = Branch->getSuccessor(BodyOnTrue ? 0 : 1);
      BasicBlock *CandidateExit = Branch->getSuccessor(BodyOnTrue ? 1 : 0);
      if (CandidateBody != Exit && CandidateExit == Exit &&
          CandidateBody != BB && BB == &F.getEntryBlock()) {
        Guard = BB;
        GuardTarget = CandidateBody;
        Count = GuardCount;
      }
      break;
    }
  }
  if (!Guard || !GuardTarget || !Count) {
    Reason = "missing_count_zero_entry_guard";
    return false;
  }

  bool HasSetupBlock = Blocks.size() == 4;
  if (HasSetupBlock) {
    auto *SetupBranch = dyn_cast<BranchInst>(GuardTarget->getTerminator());
    if (!SetupBranch || !SetupBranch->isUnconditional()) {
      Reason = "optional_preheader_must_branch_unconditionally";
      return false;
    }
    Preheader = GuardTarget;
    Body = SetupBranch->getSuccessor(0);
    unsigned SetupPredCount = 0;
    bool GuardIsSetupPred = false;
    for (BasicBlock *Pred : predecessors(Preheader)) {
      ++SetupPredCount;
      GuardIsSetupPred = Pred == Guard;
    }
    if (SetupPredCount != 1 || !GuardIsSetupPred || Body == Exit ||
        Body == Guard || Body == Preheader) {
      Reason = "optional_preheader_cfg_mismatch";
      return false;
    }
  } else {
    Preheader = Guard;
    Body = GuardTarget;
  }

  unsigned BodyPredCount = 0;
  bool HasPreheaderPred = false;
  bool HasBackedgePred = false;
  for (BasicBlock *Pred : predecessors(Body)) {
    ++BodyPredCount;
    HasPreheaderPred |= Pred == Preheader;
    HasBackedgePred |= Pred == Body;
  }
  if (BodyPredCount != 2 || !HasPreheaderPred || !HasBackedgePred) {
    Reason = "loop_body_cfg_mismatch";
    return false;
  }

  for (Instruction &I : *Guard) {
    if (&I == Guard->getTerminator() || isa<DbgInfoIntrinsic>(&I)) continue;
    if (!isa<ICmpInst>(&I) && !isa<CastInst>(&I) &&
        !isa<BinaryOperator>(&I)) {
      Reason = "entry_guard_contains_memory_or_side_effect";
      return false;
    }
  }
  if (HasSetupBlock) {
    for (Instruction &I : *Preheader) {
      if (&I == Preheader->getTerminator() || isa<DbgInfoIntrinsic>(&I)) continue;
      if (!isa<CastInst>(&I) && !isa<BinaryOperator>(&I)) {
        Reason = "preheader_contains_memory_or_side_effect";
        return false;
      }
    }
  }

  auto *Latch = dyn_cast<BranchInst>(Body->getTerminator());
  if (!Latch || !Latch->isConditional() ||
      !((Latch->getSuccessor(0) == Body && Latch->getSuccessor(1) == Exit) ||
        (Latch->getSuccessor(1) == Body && Latch->getSuccessor(0) == Exit))) {
    Reason = "latch_must_branch_to_body_or_exit";
    return false;
  }
  bool ExitOnTrue = Latch->getSuccessor(0) == Exit;
  auto *LatchCmp = dyn_cast<ICmpInst>(Latch->getCondition());
  if (!LatchCmp) {
    Reason = "unsupported_latch_condition";
    return false;
  }

  Value *CounterUpdate = nullptr;
  PHINode *IndexPhi = nullptr;
  bool ExitConditionProven = false;
  auto IsExitComparison = [LatchCmp, ExitOnTrue](Value *Update,
                                                   Value *Bound) {
    if (LatchCmp->getOperand(0) != Update || LatchCmp->getOperand(1) != Bound)
      if (LatchCmp->getOperand(1) != Update || LatchCmp->getOperand(0) != Bound)
        return false;
    switch (LatchCmp->getPredicate()) {
    case ICmpInst::ICMP_EQ: return ExitOnTrue;
    case ICmpInst::ICMP_NE: return !ExitOnTrue;
    case ICmpInst::ICMP_ULT: return !ExitOnTrue;
    default: return false;
    }
  };

  for (PHINode &Phi : Body->phis()) {
    int PreIndex = Phi.getBasicBlockIndex(Preheader);
    int BackIndex = Phi.getBasicBlockIndex(Body);
    if (PreIndex < 0 || BackIndex < 0 || Phi.getNumIncomingValues() != 2)
      continue;
    Value *Initial = Phi.getIncomingValue(PreIndex);
    Value *Back = Phi.getIncomingValue(BackIndex);
    if (Phi.getType()->isIntegerTy(32) || Phi.getType()->isIntegerTy(64)) {
      if (auto *Zero = dyn_cast<ConstantInt>(Initial); Zero && Zero->isZero()) {
        auto *Add = dyn_cast<BinaryOperator>(Back);
        if (!Add || Add->getOpcode() != Instruction::Add ||
            (Add->getOperand(0) != &Phi && Add->getOperand(1) != &Phi))
          continue;
        Value *Step = Add->getOperand(Add->getOperand(0) == &Phi ? 1 : 0);
        auto *One = dyn_cast<ConstantInt>(Step);
        if (!One || !One->isOne()) continue;
        Value *Bound = nullptr;
        if (LatchCmp->getOperand(0) == Add) Bound = LatchCmp->getOperand(1);
        else if (LatchCmp->getOperand(1) == Add) Bound = LatchCmp->getOperand(0);
        if (!isCountValue(Bound, Count, Phi.getType()->getIntegerBitWidth()) ||
            !IsExitComparison(Add, Bound)) continue;
        IndexPhi = &Phi;
        CounterUpdate = Add;
        ExitConditionProven = true;
        break;
      }
      if (isCountValue(Initial, Count, Phi.getType()->getIntegerBitWidth())) {
        auto *Sub = dyn_cast<BinaryOperator>(Back);
        if (!Sub) continue;
        bool IsDecrement = false;
        if (Sub->getOpcode() == Instruction::Sub && Sub->getOperand(0) == &Phi) {
          auto *One = dyn_cast<ConstantInt>(Sub->getOperand(1));
          IsDecrement = One && One->isOne();
        } else if (Sub->getOpcode() == Instruction::Add &&
                   (Sub->getOperand(0) == &Phi || Sub->getOperand(1) == &Phi)) {
          Value *Step = Sub->getOperand(Sub->getOperand(0) == &Phi ? 1 : 0);
          auto *MinusOne = dyn_cast<ConstantInt>(Step);
          IsDecrement = MinusOne && MinusOne->isMinusOne();
        }
        if (!IsDecrement) continue;
        Value *Zero = nullptr;
        if (LatchCmp->getOperand(0) == Sub) Zero = LatchCmp->getOperand(1);
        else if (LatchCmp->getOperand(1) == Sub) Zero = LatchCmp->getOperand(0);
        auto *ZeroConst = dyn_cast_or_null<ConstantInt>(Zero);
        if (!ZeroConst || !ZeroConst->isZero()) continue;
        if (!((LatchCmp->getPredicate() == ICmpInst::ICMP_EQ && ExitOnTrue) ||
              (LatchCmp->getPredicate() == ICmpInst::ICMP_NE && !ExitOnTrue)))
          continue;
        CounterUpdate = Sub;
        ExitConditionProven = true;
        break;
      }
    }
  }
  if (!CounterUpdate || !ExitConditionProven) {
    Reason = "no_proven_unit_stride_counter_and_latch";
    return false;
  }

  for (Instruction &I : *Exit)
    if (!isa<ReturnInst>(&I) && !isa<DbgInfoIntrinsic>(&I)) {
      Reason = "exit_block_contains_extra_instruction";
      return false;
    }

  DenseMap<PHINode *, Argument *> PointerRoots;
  SmallPtrSet<GetElementPtrInst *, 8> PointerSteps;
  for (PHINode &Phi : Body->phis()) {
    if (!Phi.getType()->isPointerTy() || pointerAS(&Phi) != 1) continue;
    int PreIndex = Phi.getBasicBlockIndex(Preheader);
    int BackIndex = Phi.getBasicBlockIndex(Body);
    if (PreIndex < 0 || BackIndex < 0 || Phi.getNumIncomingValues() != 2) {
      Reason = "unsupported_guest_pointer_phi";
      return false;
    }
    auto *Root = dyn_cast<Argument>(Phi.getIncomingValue(PreIndex));
    auto *Step = dyn_cast<GetElementPtrInst>(Phi.getIncomingValue(BackIndex));
    if (!Root || pointerAS(Root) != 1 || !Step ||
        Step->getPointerOperand() != &Phi || !hasConstantByteOffset(Step, DL, 4)) {
      Reason = "guest_pointer_phi_not_unit_stride";
      return false;
    }
    PointerRoots[&Phi] = Root;
    PointerSteps.insert(Step);
  }

  auto ResolveGuestRoot = [&PointerRoots](Value *Pointer) -> Argument * {
    if (auto *GEP = dyn_cast<GetElementPtrInst>(Pointer)) Pointer = GEP->getPointerOperand();
    if (auto *Phi = dyn_cast<PHINode>(Pointer)) {
      auto It = PointerRoots.find(Phi);
      return It == PointerRoots.end() ? nullptr : It->second;
    }
    auto *Arg = dyn_cast<Argument>(Pointer);
    return Arg && pointerAS(Arg) == 1 ? Arg : nullptr;
  };

  SmallVector<GetElementPtrInst *, 4> AccessGEPs;
  SmallVector<LoadInst *, 2> GuestLoads;
  SmallVector<StoreInst *, 2> GuestStores;
  SmallVector<BinaryOperator *, 4> BodyBinaryOps;
  SmallVector<ZExtInst *, 4> BodyZExts;
  for (Instruction &I : *Body) {
    if (isa<PHINode>(&I) || &I == Latch || &I == CounterUpdate ||
        &I == LatchCmp || isa<DbgInfoIntrinsic>(&I)) continue;
    if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
      if (PointerSteps.contains(GEP)) continue;
      if (GEP->getPointerAddressSpace() != 1) {
        Reason = "non_guest_gep_in_loop";
        return false;
      }
      AccessGEPs.push_back(GEP);
    } else if (auto *Load = dyn_cast<LoadInst>(&I)) {
      if (pointerAS(Load->getPointerOperand()) != 1 || Load->isAtomic() ||
          Load->isVolatile() || !Load->getType()->isIntegerTy(32)) {
        Reason = "unsupported_guest_load";
        return false;
      }
      GuestLoads.push_back(Load);
    } else if (auto *Store = dyn_cast<StoreInst>(&I)) {
      if (pointerAS(Store->getPointerOperand()) != 1 || Store->isAtomic() ||
          Store->isVolatile() || !Store->getValueOperand()->getType()->isIntegerTy(32)) {
        Reason = "unsupported_guest_store";
        return false;
      }
      GuestStores.push_back(Store);
    } else if (auto *Binary = dyn_cast<BinaryOperator>(&I)) {
      BodyBinaryOps.push_back(Binary);
    } else if (auto *ZExt = dyn_cast<ZExtInst>(&I)) {
      BodyZExts.push_back(ZExt);
    } else {
      Reason = "extra_loop_side_effect_or_control";
      return false;
    }
  }
  if (GuestStores.size() != 1 ||
      (GuestLoads.size() != 0 && GuestLoads.size() != 1)) {
    Reason = "unsupported_guest_access_count";
    return false;
  }

  Argument *Dst = ResolveGuestRoot(GuestStores[0]->getPointerOperand());
  Argument *Src = GuestLoads.empty() ? nullptr :
      ResolveGuestRoot(GuestLoads[0]->getPointerOperand());
  if (!Dst || (GuestLoads.size() && !Src) || Dst == Src) {
    Reason = "guest_access_root_not_single_argument";
    return false;
  }
  bool HasPointerIv = !PointerRoots.empty();
  if (HasPointerIv) {
    for (GetElementPtrInst *GEP : AccessGEPs) {
      if (!hasConstantByteOffset(GEP, DL, 0) || !PointerRoots.count(
              dyn_cast<PHINode>(GEP->getPointerOperand()))) {
        Reason = "pointer_iv_access_has_nonzero_or_ambiguous_offset";
        return false;
      }
    }
    if (!PointerRoots.count(dyn_cast<PHINode>(GuestStores[0]->getPointerOperand())) &&
        !isa<GetElementPtrInst>(GuestStores[0]->getPointerOperand())) {
      Reason = "destination_pointer_iv_missing";
      return false;
    }
    if (!GuestLoads.empty() &&
        !PointerRoots.count(dyn_cast<PHINode>(GuestLoads[0]->getPointerOperand())) &&
        !isa<GetElementPtrInst>(GuestLoads[0]->getPointerOperand())) {
      Reason = "source_pointer_iv_missing";
      return false;
    }
  } else {
    if (!IndexPhi || AccessGEPs.size() != (GuestLoads.empty() ? 1u : 2u)) {
      Reason = "indexed_loop_missing_unit_stride_gep";
      return false;
    }
    int IndexSignMode = -1;
    for (GetElementPtrInst *GEP : AccessGEPs) {
      if (!GEP->getSourceElementType()->isIntegerTy(32) || GEP->getNumIndices() != 1 ||
          GEP->getPointerOperand() != (GEP == dyn_cast<GetElementPtrInst>(
                  GuestStores[0]->getPointerOperand()) ? Dst : Src)) {
        Reason = "indexed_guest_gep_shape_mismatch";
        return false;
      }
      Value *Index = GEP->getOperand(1);
      bool Matches = Index == IndexPhi;
      if (auto *Ext = dyn_cast<ZExtInst>(Index)) Matches |= Ext->getOperand(0) == IndexPhi;
      if (!Matches) {
        Reason = "guest_gep_index_not_induction_variable";
        return false;
      }
      int ThisSignMode = Index == IndexPhi && IndexPhi->getType()->isIntegerTy(32)
          ? 1 : 0;
      if (IndexSignMode >= 0 && IndexSignMode != ThisSignMode) {
        Reason = "mixed_guest_gep_index_extensions";
        return false;
      }
      IndexSignMode = ThisSignMode;
    }
    Out.SignedIndex = IndexSignMode == 1;
  }

  Value *Scalar = nullptr;
  if (GuestLoads.empty()) {
    if (!BodyBinaryOps.empty()) {
      Reason = "write_loop_has_extra_arithmetic";
      return false;
    }
    Scalar = GuestStores[0]->getValueOperand();
    if (!isI32Scalar(Scalar)) {
      Reason = "write_value_not_scalar_argument_or_constant";
      return false;
    }
  } else {
    auto *Xor = dyn_cast<BinaryOperator>(GuestStores[0]->getValueOperand());
    if (!Xor || Xor->getOpcode() != Instruction::Xor ||
        BodyBinaryOps.size() != 1 || BodyBinaryOps[0] != Xor) {
      Reason = "rw_loop_must_be_one_xor";
      return false;
    }
    if (Xor->getOperand(0) == GuestLoads[0]) Scalar = Xor->getOperand(1);
    else if (Xor->getOperand(1) == GuestLoads[0]) Scalar = Xor->getOperand(0);
    if (!isI32Scalar(Scalar)) {
      Reason = "rw_mask_not_scalar_argument_or_constant";
      return false;
    }
  }

  for (ZExtInst *Ext : BodyZExts) {
    bool UsedAsIndex = false;
    for (GetElementPtrInst *GEP : AccessGEPs)
      UsedAsIndex |= GEP->getOperand(1) == Ext;
    if (!IndexPhi || Ext->getOperand(0) != IndexPhi ||
        !Ext->getType()->isIntegerTy(64) || !UsedAsIndex) {
      Reason = "unsupported_extension_in_loop";
      return false;
    }
  }
  for (Argument &A : F.args()) {
    if (A.getType()->isPointerTy()) {
      if (pointerAS(&A) != 1 || (&A != Dst && &A != Src)) {
        Reason = "extra_or_private_pointer_argument";
        return false;
      }
    } else if (&A != Count && &A != Scalar && !A.getType()->isIntegerTy(32)) {
      Reason = "unsupported_scalar_argument";
      return false;
    }
  }
  if (F.arg_size() != (GuestLoads.empty() ? 3u : 4u)) {
    Reason = "unexpected_argument_count";
    return false;
  }

  Out.Dst = Dst;
  Out.Src = Src;
  Out.Count = Count;
  Out.Scalar = Scalar;
  Out.ReadWrite = !GuestLoads.empty();
  Reason.clear();
  return true;
}

bool matchPageSliceLoop(Function &F, const DataLayout &DL, PageSliceLoop &Out,
                        std::string &Reason) {
  if (matchUnrotatedPageSliceLoop(F, Out)) return true;
  Out = PageSliceLoop{};
  return matchRotatedPageSliceLoop(F, DL, Out, Reason);
}

// A conservative descriptor for a one-block innermost pixel loop inside a
// larger function. The existing whole-function matcher remains the first path
// for the tiny standalone fixtures; this descriptor lets LoopInfo identify and
// version only the inner loop while leaving its enclosing Wine loops intact.
struct NestedPageSliceLoop {
  Loop *L = nullptr;
  BasicBlock *Header = nullptr;
  BasicBlock *Preheader = nullptr;
  BasicBlock *Exit = nullptr;
  struct GuestStream {
    PHINode *Phi = nullptr;
    Value *Base = nullptr;
    bool IndexedByCounter = false;
    Type *ElementType = nullptr;
    unsigned ElementBytes = 0;

    bool valid() const { return Phi || Base; }
  };
  SmallVector<PHINode *, 8> Phis;
  PHINode *Counter = nullptr;
  Value *Bound = nullptr;
  Value *Initial = nullptr;
  bool CountsDown = false;
  bool SignedBound = false;
  bool ReadOnly = false;
  GuestStream Dst;
  GuestStream Src;
  PHINode *Reduction = nullptr;
  PHINode *ReductionExit = nullptr;
  SmallVector<std::pair<PHINode *, PHINode *>, 4> LiveOutBackPhis;
  SmallVector<std::pair<PHINode *, PHINode *>, 4> MergeLiveOutBackPhis;
  bool ReadsDst = false;
  bool BulkCopy = false;
  bool HasPrivateLutLoad = false;
  SmallVector<LoadInst *, 2> Loads;
  SmallVector<LoadInst *, 2> DstLoads;
  StoreInst *Store = nullptr;
};

bool loopLatchExitsOn(ICmpInst *Cmp, bool ExitOnTrue, ICmpInst::Predicate Pred) {
  if (Cmp->getPredicate() != Pred) return false;
  if (Pred == ICmpInst::ICMP_EQ) return ExitOnTrue;
  return !ExitOnTrue;
}

Value *loopMappedValue(Value *V, DenseMap<Value *, Value *> &Map) {
  auto It = Map.find(V);
  return It == Map.end() ? V : It->second;
}

bool isHoistableTripExpression(Value *V, Loop &L,
                               SmallPtrSetImpl<Instruction *> &Visited) {
  if (L.isLoopInvariant(V)) return true;
  auto *I = dyn_cast<Instruction>(V);
  if (!I || I->getParent() != L.getHeader() ||
      !I->getType()->isIntegerTy()) return false;
  if (Visited.contains(I)) return true;
  if (auto *Load = dyn_cast<LoadInst>(I)) {
    if (pointerAS(Load->getPointerOperand()) != 0 || Load->isAtomic() ||
        Load->isVolatile() || !Load->getType()->isIntegerTy() ||
        !L.isLoopInvariant(Load->getPointerOperand())) return false;
  } else if (!isa<BinaryOperator>(I) && !isa<CastInst>(I) &&
             !isa<CmpInst>(I) && !isa<SelectInst>(I)) {
    return false;
  }
  Visited.insert(I);
  for (Value *Operand : I->operand_values())
    if (!isHoistableTripExpression(Operand, L, Visited)) return false;
  return true;
}

Value *cloneTripExpression(Value *V, Loop &L, IRBuilder<> &B,
                           DenseMap<Value *, Value *> &Cloned) {
  if (L.isLoopInvariant(V)) return V;
  auto It = Cloned.find(V);
  if (It != Cloned.end()) return It->second;
  auto *I = cast<Instruction>(V);
  Instruction *Copy = I->clone();
  for (unsigned Op = 0; Op != Copy->getNumOperands(); ++Op)
    Copy->setOperand(Op, cloneTripExpression(Copy->getOperand(Op), L, B, Cloned));
  B.Insert(Copy);
  Cloned[V] = Copy;
  return Copy;
}

Value *narrowBackingLength(Value *Length, IRBuilder<> &B, Instruction *At) {
  if (Length->getType()->isIntegerTy(32)) return Length;
  if (auto *ZExt = dyn_cast<ZExtInst>(Length)) {
    if (ZExt->getSrcTy()->isIntegerTy(32)) return ZExt->getOperand(0);
  }
  if (auto *CI = dyn_cast<ConstantInt>(Length)) {
    if (CI->getValue().getActiveBits() <= 32)
      return ConstantInt::get(Type::getInt32Ty(B.getContext()),
                              CI->getZExtValue());
  }
  reject(At, "BACKING_BULK_LENGTH_NOT_PROVEN_I32");
}

bool sameGuestStream(const NestedPageSliceLoop::GuestStream &A,
                     const NestedPageSliceLoop::GuestStream &B) {
  return A.valid() && B.valid() && A.Phi == B.Phi && A.Base == B.Base &&
         A.IndexedByCounter == B.IndexedByCounter &&
         A.ElementBytes == B.ElementBytes;
}

unsigned guestIntegerBytes(Type *Ty) {
  auto *IntegerTy = dyn_cast_or_null<IntegerType>(Ty);
  if (!IntegerTy) return 0;
  switch (IntegerTy->getBitWidth()) {
  case 8: return 1;
  case 16: return 2;
  case 32: return 4;
  case 64: return 8;
  default: return 0;
  }
}

// The page-slice loop matcher treats scalar floating-point elements as their
// ABI byte widths while keeping the scalar GuestVA marker ABI unchanged.
unsigned guestAccessBytes(Type *Ty) {
  if (Ty && Ty->isFloatTy()) return 4;
  if (Ty && Ty->isDoubleTy()) return 8;
  return guestIntegerBytes(Ty);
}

bool isUnitGuestPointerStep(GetElementPtrInst *Step, const DataLayout &DL) {
  if (!Step || Step->getPointerAddressSpace() != 1) return false;
  for (unsigned Bytes : {1u, 2u, 4u, 8u})
    if (hasConstantByteOffset(Step, DL, Bytes)) return true;
  return false;
}

bool isSteppedGuestPhi(PHINode *Phi, Loop &L,
                       const SmallPtrSetImpl<GetElementPtrInst *> &PointerSteps) {
  if (!Phi || Phi->getParent() != L.getHeader() || pointerAS(Phi) != 1)
    return false;
  int BackIndex = Phi->getBasicBlockIndex(L.getHeader());
  if (BackIndex < 0) return false;
  auto *Step = dyn_cast<GetElementPtrInst>(Phi->getIncomingValue(BackIndex));
  return Step && PointerSteps.contains(Step);
}

bool isCounterIndexedGuestGEP(GetElementPtrInst *GEP, Loop &L,
                              PHINode *Counter) {
  return GEP && GEP->getPointerAddressSpace() == 1 &&
         GEP->getNumIndices() == 1 &&
         guestAccessBytes(GEP->getSourceElementType()) != 0 &&
         GEP->getOperand(1) == Counter &&
         pointerAS(GEP->getPointerOperand()) == 1 &&
         L.isLoopInvariant(GEP->getPointerOperand());
}

NestedPageSliceLoop::GuestStream guestStreamForAccess(
    Value *Pointer, Type *AccessType, Loop &L, const DataLayout &DL,
    PHINode *Counter,
    const SmallPtrSetImpl<GetElementPtrInst *> &PointerSteps) {
  using GuestStream = NestedPageSliceLoop::GuestStream;
  unsigned AccessBytes = guestAccessBytes(AccessType);
  if (!AccessBytes) return {};
  if (auto *Phi = dyn_cast<PHINode>(Pointer)) {
    if (isSteppedGuestPhi(Phi, L, PointerSteps)) {
      auto *Step = cast<GetElementPtrInst>(
          Phi->getIncomingValue(Phi->getBasicBlockIndex(L.getHeader())));
      if (hasConstantByteOffset(Step, DL, AccessBytes))
        return GuestStream{Phi, nullptr, false, AccessType, AccessBytes};
    }
    return {};
  }
  auto *GEP = dyn_cast<GetElementPtrInst>(Pointer);
  if (!GEP || GEP->getPointerAddressSpace() != 1) return {};
  if (hasConstantByteOffset(GEP, DL, 0)) {
    auto *Phi = dyn_cast<PHINode>(GEP->getPointerOperand());
    if (isSteppedGuestPhi(Phi, L, PointerSteps)) {
      auto *Step = cast<GetElementPtrInst>(
          Phi->getIncomingValue(Phi->getBasicBlockIndex(L.getHeader())));
      if (hasConstantByteOffset(Step, DL, AccessBytes))
        return GuestStream{Phi, nullptr, false, AccessType, AccessBytes};
    }
  }
  if (isCounterIndexedGuestGEP(GEP, L, Counter) &&
      guestAccessBytes(GEP->getSourceElementType()) == AccessBytes)
    return GuestStream{nullptr, GEP->getPointerOperand(), true, AccessType,
                       AccessBytes};
  return {};
}

bool hasPackedByteChannelDivisionPattern(const NestedPageSliceLoop &Shape) {
  if ((Shape.Dst.ElementBytes != 4 && Shape.Dst.ElementBytes != 2) ||
      !Shape.Src.valid() || Shape.Src.ElementBytes != 4 || Shape.ReadOnly)
    return false;

  bool HasDiv255 = false;
  unsigned ConstantByteShifts = 0;
  for (Instruction &I : *Shape.Header) {
    auto *BO = dyn_cast<BinaryOperator>(&I);
    if (!BO) continue;
    if (BO->getOpcode() == Instruction::UDiv) {
      auto *Divisor = dyn_cast<ConstantInt>(BO->getOperand(1));
      HasDiv255 |= Divisor && Divisor->equalsInt(255);
    }
    if (BO->getOpcode() != Instruction::LShr &&
        BO->getOpcode() != Instruction::Shl)
      continue;
    auto *Shift = dyn_cast<ConstantInt>(BO->getOperand(1));
    if (!Shift) continue;
    if (Shift->equalsInt(8)) ConstantByteShifts |= 1;
    else if (Shift->equalsInt(16)) ConstantByteShifts |= 2;
    else if (Shift->equalsInt(24)) ConstantByteShifts |= 4;
  }
  // This is a semantic-shape hint only: packed 32-bit pixels with byte-lane
  // extraction and exact /255 arithmetic may try VF=8 over i32 elements (two
  // v128 vectors per vector iteration). It does not reinterpret pixels as
  // u16x8 and says nothing about guest mapping, aliasing, or permission.
  const bool ShiftsOk = ((ConstantByteShifts & 3) == 3);
  return HasDiv255 && ShiftsOk;
}

unsigned fastVectorWidth(const NestedPageSliceLoop &Shape,
                         bool VectorizableBacking,
                         bool PackedByteU32Candidate) {
  if (!VectorizableBacking) return 0;
  const unsigned MaxElementBytes = Shape.Src.valid() &&
          Shape.Src.ElementBytes > Shape.Dst.ElementBytes
      ? Shape.Src.ElementBytes : Shape.Dst.ElementBytes;
  unsigned Width = 16 / MaxElementBytes;
  if (PackedByteU32Candidate && hasPackedByteChannelDivisionPattern(Shape))
    Width *= 2;
  return Width;
}

Value *guestStreamPointerAtState(const NestedPageSliceLoop::GuestStream &Stream,
                                 DenseMap<PHINode *, PHINode *> &StatePhis,
                                 PHINode *Counter, IRBuilder<> &B) {
  if (Stream.Phi) return StatePhis.lookup(Stream.Phi);
  Value *Index = StatePhis.lookup(Counter);
  return B.CreateGEP(Stream.ElementType, Stream.Base, Index,
                     "page.slice.inner.stream.va");
}

bool matchNestedPageSliceLoop(Loop &L, const DataLayout &DL,
                              NestedPageSliceLoop &Out, std::string &Reason) {
  struct BulkCopyCandidateTrace {
    Function &F;
    Loop &L;
    const std::string &MatchReason;
    bool Matched = false;
    const char *ResultReason = nullptr;

    ~BulkCopyCandidateTrace() {
      if (!F.getName().contains("copy")) return;
      errs() << "KWFEX_BULK_COPY_CANDIDATE fn=" << F.getName()
             << " loop=" << L.getHeader()->getName()
             << " matched=" << (Matched ? 1 : 0) << " reason=";
      if (ResultReason) errs() << ResultReason;
      else if (!MatchReason.empty()) errs() << MatchReason;
      else errs() << "unsupported_copy_candidate_shape";
      errs() << "\n";
    }
  } CopyTrace{*L.getHeader()->getParent(), L, Reason};

  Out = NestedPageSliceLoop{};
  if (!L.isInnermost()) {
    Reason = "loop_not_innermost";
    return false;
  }
  if (L.getBlocks().size() != 1) {
    Reason = "innermost_loop_not_single_block";
    return false;
  }
  BasicBlock *Header = L.getHeader();
  BasicBlock *Preheader = L.getLoopPreheader();
  BasicBlock *Exit = L.getExitBlock();
  auto *Latch = dyn_cast_or_null<BranchInst>(Header->getTerminator());
  if (!Preheader || !Exit || !Latch || !Latch->isConditional() ||
      L.getLoopLatch() != Header) {
    Reason = "missing_dedicated_preheader_latch_or_exit";
    return false;
  }
  auto *PreBranch = dyn_cast<BranchInst>(Preheader->getTerminator());
  if (!PreBranch || !PreBranch->isUnconditional() ||
      PreBranch->getSuccessor(0) != Header) {
    Reason = "preheader_not_single_entry";
    return false;
  }

  BasicBlock *Outside = nullptr;
  bool ExitOnTrue = false;
  for (unsigned I = 0; I != 2; ++I) {
    BasicBlock *Succ = Latch->getSuccessor(I);
    if (Succ == Header) continue;
    if (L.contains(Succ) || Outside) {
      Reason = "loop_has_multiple_or_internal_exit_edges";
      return false;
    }
    Outside = Succ;
    ExitOnTrue = I == 0;
  }
  if (!Outside || Outside != Exit) {
    Reason = "loop_exit_not_unique";
    return false;
  }
  auto *Cmp = dyn_cast<ICmpInst>(Latch->getCondition());
  if (!Cmp) {
    Reason = "loop_latch_not_integer_compare";
    return false;
  }

  unsigned PredCount = 0;
  bool HasPreheader = false, HasBackedge = false;
  for (BasicBlock *Pred : predecessors(Header)) {
    ++PredCount;
    HasPreheader |= Pred == Preheader;
    HasBackedge |= Pred == Header;
  }
  if (PredCount != 2 || !HasPreheader || !HasBackedge) {
    Reason = "single_block_loop_predecessors_not_canonical";
    return false;
  }

  for (PHINode &Phi : Header->phis()) {
    int PreIndex = Phi.getBasicBlockIndex(Preheader);
    int BackIndex = Phi.getBasicBlockIndex(Header);
    if (PreIndex < 0 || BackIndex < 0 || Phi.getNumIncomingValues() != 2) {
      Reason = "loop_phi_has_noncanonical_incoming_edges";
      return false;
    }
    Value *Initial = Phi.getIncomingValue(PreIndex);
    Value *Back = Phi.getIncomingValue(BackIndex);
    if (!L.isLoopInvariant(Initial)) {
      Reason = "loop_phi_initial_value_not_invariant";
      return false;
    }
    if (Phi.getType()->isPointerTy()) {
      if (pointerAS(&Phi) != 1) {
        Reason = "private_pointer_phi_in_pixel_loop";
        return false;
      }
      auto *Step = dyn_cast<GetElementPtrInst>(Back);
      if (!Step || Step->getPointerOperand() != &Phi ||
          !isUnitGuestPointerStep(Step, DL) || pointerAS(Initial) != 1) {
        Reason = "guest_pointer_phi_stride_not_unit_width";
        return false;
      }
    } else if (!Phi.getType()->isIntegerTy(32) &&
               !Phi.getType()->isIntegerTy(64) &&
               !Phi.getType()->isFloatTy() &&
               !Phi.getType()->isDoubleTy()) {
      Reason = "unsupported_loop_carried_value_type";
      return false;
    }
    Out.Phis.push_back(&Phi);
  }

  // Find the one loop-carried counter that proves a positive, unit-stride
  // trip count. Other integer PHIs are allowed as pure pixel accumulators and
  // are cloned unchanged into the fast loop.
  for (PHINode *Phi : Out.Phis) {
    if (!Phi->getType()->isIntegerTy(32) && !Phi->getType()->isIntegerTy(64))
      continue;
    int PreIndex = Phi->getBasicBlockIndex(Preheader);
    int BackIndex = Phi->getBasicBlockIndex(Header);
    Value *Initial = Phi->getIncomingValue(PreIndex);
    Value *Back = Phi->getIncomingValue(BackIndex);
    auto *Update = dyn_cast<BinaryOperator>(Back);
    if (!Update) continue;

    bool ZeroInit = isa<ConstantInt>(Initial) &&
        cast<ConstantInt>(Initial)->isZero();
    bool SignedLess = Cmp->getPredicate() == ICmpInst::ICMP_SLT &&
        !ExitOnTrue && Cmp->getOperand(0) == Update;
    SmallPtrSet<Instruction *, 8> InitVisited;
    bool NonZeroSignedInit = !ZeroInit && SignedLess &&
        isHoistableTripExpression(Initial, L, InitVisited);
    if ((ZeroInit || NonZeroSignedInit) &&
        Update->getOpcode() == Instruction::Add &&
        (Update->getOperand(0) == Phi || Update->getOperand(1) == Phi)) {
      Value *Step = Update->getOperand(Update->getOperand(0) == Phi ? 1 : 0);
      auto *One = dyn_cast<ConstantInt>(Step);
      bool HasUpdateCompare = Cmp->getOperand(0) == Update || Cmp->getOperand(1) == Update;
      Value *Bound = HasUpdateCompare
          ? Cmp->getOperand(Cmp->getOperand(0) == Update ? 1 : 0) : nullptr;
      SmallPtrSet<Instruction *, 8> TripVisited;
      bool BoundIsHoistable = Bound &&
          isHoistableTripExpression(Bound, L, TripVisited);
      if (One && One->isOne() && HasUpdateCompare &&
          BoundIsHoistable && Bound->getType() == Phi->getType() &&
          ((ZeroInit && loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_EQ)) ||
           (ZeroInit && loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE)) ||
           (ZeroInit && Cmp->getPredicate() == ICmpInst::ICMP_ULT && !ExitOnTrue &&
            Cmp->getOperand(0) == Update) || SignedLess)) {
        if (Out.Counter) {
          Reason = "multiple_unit_stride_counters";
          return false;
        }
        Out.Counter = Phi;
        Out.Bound = Bound;
        Out.Initial = NonZeroSignedInit ? Initial : nullptr;
        Out.CountsDown = false;
        Out.SignedBound = SignedLess;
      }
    }

    bool IsDecrement = false;
    if (Update->getOpcode() == Instruction::Sub && Update->getOperand(0) == Phi) {
      auto *One = dyn_cast<ConstantInt>(Update->getOperand(1));
      IsDecrement = One && One->isOne();
    } else if (Update->getOpcode() == Instruction::Add &&
               (Update->getOperand(0) == Phi || Update->getOperand(1) == Phi)) {
      auto *MinusOne = dyn_cast<ConstantInt>(
          Update->getOperand(Update->getOperand(0) == Phi ? 1 : 0));
      IsDecrement = MinusOne && MinusOne->isMinusOne();
    }
    bool ComparesUpdate = Cmp->getOperand(0) == Update || Cmp->getOperand(1) == Update;
    Value *Other = ComparesUpdate
        ? Cmp->getOperand(Cmp->getOperand(0) == Update ? 1 : 0) : nullptr;
    auto *Zero = dyn_cast_or_null<ConstantInt>(Other);
    if (IsDecrement && ComparesUpdate && Zero && Zero->isZero() &&
        loopLatchExitsOn(Cmp, ExitOnTrue, Cmp->getPredicate()) &&
        (Cmp->getPredicate() == ICmpInst::ICMP_EQ ||
         Cmp->getPredicate() == ICmpInst::ICMP_NE)) {
      if (Out.Counter) {
        Reason = "multiple_unit_stride_counters";
        return false;
      }
      Out.Counter = Phi;
      Out.Bound = Initial;
      Out.CountsDown = true;
    }
  }
  if (!Out.Counter) {
    Reason = "no_invariant_unit_stride_trip_count";
    return false;
  }

  SmallPtrSet<GetElementPtrInst *, 8> PointerSteps;
  for (PHINode *Phi : Out.Phis) {
    if (!Phi->getType()->isPointerTy()) continue;
    PointerSteps.insert(cast<GetElementPtrInst>(
        Phi->getIncomingValue(Phi->getBasicBlockIndex(Header))));
  }

  for (Instruction &I : *Header) {
    if (isa<PHINode>(&I) || &I == Latch || isa<DbgInfoIntrinsic>(&I)) continue;
    if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
      if (GEP->getPointerAddressSpace() == 1 &&
          !PointerSteps.contains(GEP) && !hasConstantByteOffset(GEP, DL, 0) &&
          !isCounterIndexedGuestGEP(GEP, L, Out.Counter)) {
        Reason = "non-unit-or-unrooted-guest-gep_in_inner_loop";
        return false;
      }
      continue;
    }
    if (auto *Load = dyn_cast<LoadInst>(&I)) {
      if (Load->isAtomic() || Load->isVolatile()) {
        Reason = "unsupported_guest_load_in_inner_loop";
        return false;
      }
      if (pointerAS(Load->getPointerOperand()) == 1) {
        if (!guestAccessBytes(Load->getType())) {
          Reason = "unsupported_guest_load_in_inner_loop";
          return false;
        }
        Out.Loads.push_back(Load);
      } else if (pointerAS(Load->getPointerOperand()) != 0 ||
                 Load->getType()->isPointerTy()) {
        Reason = "unsupported_private_load_in_inner_loop";
        return false;
      } else if (!L.isLoopInvariant(Load->getPointerOperand())) {
        const Value *Obj = getUnderlyingObject(Load->getPointerOperand());
        bool IsSafeLut = isa<AllocaInst>(Obj) ||
                         (isa<GlobalVariable>(Obj) &&
                          cast<GlobalVariable>(Obj)->isConstant());
        if (!IsSafeLut) {
          Reason = "unsupported_private_load_in_inner_loop";
          return false;
        }
        Out.HasPrivateLutLoad = true;
      }
      continue;
    }
    if (auto *Store = dyn_cast<StoreInst>(&I)) {
      if (pointerAS(Store->getPointerOperand()) != 1 || Store->isAtomic() ||
          Store->isVolatile() ||
          !guestAccessBytes(Store->getValueOperand()->getType()) ||
          Out.Store) {
        Reason = "unsupported_guest_store_in_inner_loop";
        return false;
      }
      Out.Store = Store;
      continue;
    }
    if (!isa<BinaryOperator>(&I) && !isa<CastInst>(&I) &&
        !isa<CmpInst>(&I) && !isa<SelectInst>(&I)) {
      Reason = "inner_loop_contains_call_or_side_effect";
      return false;
    }
  }
  if (Out.Loads.size() > 2) {
    Reason = "inner_loop_has_more_than_two_guest_loads";
    return false;
  }
  if (Out.Store) {
    Out.Dst = guestStreamForAccess(Out.Store->getPointerOperand(),
                                   Out.Store->getValueOperand()->getType(), L, DL,
                                   Out.Counter, PointerSteps);
    if (!Out.Dst.valid()) {
      Reason = "destination_not_a_unit_stride_guest_phi";
      return false;
    }
    for (LoadInst *Load : Out.Loads) {
      NestedPageSliceLoop::GuestStream Stream = guestStreamForAccess(
          Load->getPointerOperand(), Load->getType(), L, DL, Out.Counter,
          PointerSteps);
      if (!Stream.valid()) {
        Reason = "source_not_a_unit_stride_guest_phi";
        return false;
      }
      if (sameGuestStream(Stream, Out.Dst)) {
        Out.ReadsDst = true;
        Out.DstLoads.push_back(Load);
      } else {
        if (Out.Src.valid() && !sameGuestStream(Out.Src, Stream)) {
          Reason = "more_than_two_guest_pixel_streams";
          return false;
        }
        Out.Src = Stream;
      }
    }
  } else {
    // Read-only fast loops are limited to a single scalar reduction recurrence
    // over one or two independently checked GuestVA input streams.
    if (Out.Loads.empty()) {
      Reason = "read_only_loop_has_no_guest_loads";
      return false;
    }
    for (PHINode *Phi : Out.Phis) {
      if (Phi == Out.Counter || Phi->getType()->isPointerTy()) continue;
      Value *Back = Phi->getIncomingValue(Phi->getBasicBlockIndex(Header));
      auto *Update = dyn_cast<BinaryOperator>(Back);
      if (!Update || (Update->getOpcode() != Instruction::Add &&
                      Update->getOpcode() != Instruction::FAdd) ||
          (Update->getOperand(0) != Phi && Update->getOperand(1) != Phi))
        continue;
      if (Out.Reduction) {
        Reason = "read_only_loop_has_multiple_reduction_phis";
        return false;
      }
      Out.Reduction = Phi;
    }
    if (!Out.Reduction) {
      Reason = "read_only_loop_missing_scalar_reduction_phi";
      return false;
    }
    Out.ReadOnly = true;
    for (LoadInst *Load : Out.Loads) {
      NestedPageSliceLoop::GuestStream Stream = guestStreamForAccess(
          Load->getPointerOperand(), Load->getType(), L, DL, Out.Counter,
          PointerSteps);
      if (!Stream.valid()) {
        Reason = "read_only_source_not_a_unit_stride_guest_stream";
        return false;
      }
      if (!Out.Dst.valid() || sameGuestStream(Stream, Out.Dst)) {
        if (!Out.Dst.valid()) Out.Dst = Stream;
        Out.DstLoads.push_back(Load);
      } else if (!Out.Src.valid() || sameGuestStream(Stream, Out.Src)) {
        Out.Src = Stream;
      } else {
        Reason = "read_only_loop_has_more_than_two_guest_streams";
        return false;
      }
    }
  }

  if (Out.ReadOnly) {
    Value *ReductionBack = Out.Reduction->getIncomingValue(
        Out.Reduction->getBasicBlockIndex(Header));
    for (PHINode &ExitPhi : Exit->phis()) {
      const int HeaderIndex = ExitPhi.getBasicBlockIndex(Header);
      if (Out.ReductionExit || HeaderIndex < 0 ||
          ExitPhi.getType() != Out.Reduction->getType() ||
          ExitPhi.getIncomingValue(HeaderIndex) != ReductionBack) {
        Reason = "read_only_reduction_exit_not_lcssa";
        return false;
      }
      Out.ReductionExit = &ExitPhi;
    }
    if (!Out.ReductionExit) {
      Reason = "read_only_reduction_exit_not_lcssa";
      return false;
    }
  }

  if (!Out.ReadOnly && !Exit->phis().empty()) {
    for (PHINode &ExitPhi : Exit->phis()) {
      if (ExitPhi.getNumIncomingValues() != 1 ||
          ExitPhi.getIncomingBlock(0) != Header) {
        Reason = "inner_loop_exit_has_liveout_phis";
        return false;
      }
      Value *ExitVal = ExitPhi.getIncomingValue(0);
      PHINode *OwnerPhi = nullptr;
      for (PHINode *Phi : Out.Phis) {
        if (Phi->getIncomingValue(Phi->getBasicBlockIndex(Header)) == ExitVal) {
          OwnerPhi = Phi;
          break;
        }
      }
      if (!OwnerPhi) {
        Reason = "inner_loop_exit_has_liveout_phis";
        return false;
      }
      Out.LiveOutBackPhis.push_back({&ExitPhi, OwnerPhi});
    }
  }
  BasicBlock *ExitMerge = nullptr;
  if (!Out.ReadOnly && Exit->getSinglePredecessor() == Header) {
    if (auto *ExitBr = dyn_cast<BranchInst>(Exit->getTerminator());
        ExitBr && ExitBr->isUnconditional())
      ExitMerge = ExitBr->getSuccessor(0);
  }
  auto FindOwnerPhiForBack = [&](Value *V) -> PHINode * {
    for (PHINode *Phi : Out.Phis)
      if (Phi->getIncomingValue(Phi->getBasicBlockIndex(Header)) == V)
        return Phi;
    return nullptr;
  };
  auto IsAllowedLiveOutUse = [&](Instruction *UserInst, Value *Def) -> bool {
    if (Out.ReadOnly && UserInst == Out.ReductionExit) return true;
    auto *EP = dyn_cast<PHINode>(UserInst);
    if (!EP) return false;
    if (EP->getParent() == Exit) {
      for (auto &Pair : Out.LiveOutBackPhis)
        if (Pair.first == EP &&
            Pair.second->getIncomingValue(
                Pair.second->getBasicBlockIndex(Header)) == Def)
          return true;
      return false;
    }
    if (ExitMerge && EP->getParent() == ExitMerge) {
      int Idx = EP->getBasicBlockIndex(Exit);
      if (Idx < 0 || EP->getIncomingValue(Idx) != Def) return false;
      PHINode *OwnerPhi = FindOwnerPhiForBack(Def);
      if (!OwnerPhi) return false;
      // Ensure every incoming edge from Exit matches this OwnerPhi.
      for (unsigned k = 0; k != EP->getNumIncomingValues(); ++k)
        if (EP->getIncomingBlock(k) == Exit &&
            EP->getIncomingValue(k) != Def)
          return false;
      Out.MergeLiveOutBackPhis.push_back({EP, OwnerPhi});
      return true;
    }
    return false;
  };
  for (PHINode *Phi : Out.Phis) {
    for (User *U : Phi->users()) {
      auto *UserInst = dyn_cast<Instruction>(U);
      const bool IsReductionExitUse = Out.ReadOnly && Phi == Out.Reduction &&
          UserInst == Out.ReductionExit;
      if (!UserInst || (UserInst->getParent() != Header && !IsReductionExitUse)) {
        Reason = "loop_carried_value_escapes_inner_loop";
        return false;
      }
    }
  }
  for (Instruction &I : *Header) {
    if (isa<PHINode>(&I) || &I == Latch || isa<DbgInfoIntrinsic>(&I)) continue;
    for (User *U : I.users()) {
      auto *UserInst = dyn_cast<Instruction>(U);
      if (!UserInst || (UserInst->getParent() != Header &&
                        !IsAllowedLiveOutUse(UserInst, &I))) {
        Reason = "loop_computation_escapes_inner_loop";
        return false;
      }
    }
  }
  // A validated non-overlapping source/destination page slice is enough to
  // replace this exact one-load/one-store identity loop with one backing
  // memcpy. Keep every non-identity loop on the ordinary vectorizer path.
  const bool HasCopyStreamCandidate = Out.Src.valid() && Out.Store;
  const bool DirectSourceCopyCandidate = HasCopyStreamCandidate &&
      !Out.ReadsDst && Out.Loads.size() == 1;
  const bool IdentityCopyBody = DirectSourceCopyCandidate &&
      Out.Store->getValueOperand() == Out.Loads.front();
  bool HasOnlyCopyStatePhis = Out.Counter && Out.Dst.Phi && Out.Src.Phi &&
      Out.Dst.Phi != Out.Src.Phi && Out.Dst.Phi != Out.Counter &&
      Out.Src.Phi != Out.Counter && Out.Phis.size() == 3;
  if (HasOnlyCopyStatePhis) {
    for (PHINode *Phi : Out.Phis)
      HasOnlyCopyStatePhis &= Phi == Out.Counter || Phi == Out.Dst.Phi ||
                              Phi == Out.Src.Phi;
  }
  const bool CounterIndexedCopy = Out.Phis.size() == 1 &&
      Out.Phis.front() == Out.Counter && Out.Dst.IndexedByCounter &&
      Out.Src.IndexedByCounter;
  const bool PointerInductionCopy = HasOnlyCopyStatePhis &&
      !Out.Dst.IndexedByCounter && !Out.Src.IndexedByCounter;
  Out.BulkCopy = IdentityCopyBody &&
                 Out.Dst.ElementBytes == Out.Src.ElementBytes &&
                 (CounterIndexedCopy || PointerInductionCopy);
  if (HasCopyStreamCandidate) {
    CopyTrace.Matched = Out.BulkCopy;
    CopyTrace.ResultReason = Out.ReadsDst
        ? "destination_read_modify_write"
        : (Out.Loads.size() != 1
               ? "source_load_count_not_one"
               : (!IdentityCopyBody
                      ? "store_value_not_direct_source_load"
                      : (!CounterIndexedCopy && !PointerInductionCopy
                             ? "unsupported_copy_state_shape"
                             : "validated_identity_copy")));
  }

  Out.L = &L;
  Out.Header = Header;
  Out.Preheader = Preheader;
  Out.Exit = Exit;
  Reason.clear();
  return true;
}

FunctionCallee addWasmImport(Module &M, StringRef Symbol, StringRef ImportModule,
                             StringRef ImportName, FunctionType *FT) {
  FunctionCallee Callee = M.getOrInsertFunction(Symbol, FT);
  auto *Fn = dyn_cast<Function>(Callee.getCallee()->stripPointerCasts());
  if (!Fn) reject(nullptr, "CANNOT_CREATE_PAGE_SLICE_IMPORT");
  Fn->addFnAttr("wasm-import-module", ImportModule);
  Fn->addFnAttr("wasm-import-name", ImportName);
  return Callee;
}

void setLoopVectorization(Instruction *Terminator, bool Enabled,
                          bool DisableNonforced = false,
                          unsigned VectorWidth = 0,
                          MDNode *ParallelAccessGroup = nullptr) {
  LLVMContext &C = Terminator->getContext();
  Metadata *Property[] = {
      MDString::get(C, "llvm.loop.vectorize.enable"),
      ConstantAsMetadata::get(ConstantInt::get(Type::getInt1Ty(C), Enabled)),
  };
  SmallVector<Metadata *, 5> Operands = {nullptr, MDNode::get(C, Property)};
  if (!Enabled && DisableNonforced) {
    Metadata *DisableProperty[] = {MDString::get(C, "llvm.loop.disable_nonforced")};
    Operands.push_back(MDNode::get(C, DisableProperty));
  }
  if (Enabled && VectorWidth) {
    Metadata *WidthProperty[] = {
        MDString::get(C, "llvm.loop.vectorize.width"),
        ConstantAsMetadata::get(ConstantInt::get(Type::getInt32Ty(C),
                                                 VectorWidth)),
    };
    Operands.push_back(MDNode::get(C, WidthProperty));
  }
  if (Enabled && ParallelAccessGroup) {
    Metadata *ParallelProperty[] = {
        MDString::get(C, "llvm.loop.parallel_accesses"),
        ParallelAccessGroup,
    };
    Operands.push_back(MDNode::get(C, ParallelProperty));
  }
  MDNode *LoopID = MDNode::getDistinct(C, Operands);
  LoopID->replaceOperandWith(0, LoopID);
  Terminator->setMetadata(LLVMContext::MD_loop, LoopID);
}

bool isLoopVectorizationEnabled(const Loop &L) {
  const MDNode *LoopID = L.getLoopID();
  if (!LoopID) return false;
  for (unsigned I = 1; I < LoopID->getNumOperands(); ++I) {
    const auto *Property = dyn_cast_or_null<MDNode>(LoopID->getOperand(I));
    if (!Property || Property->getNumOperands() != 2) continue;
    const auto *Name = dyn_cast_or_null<MDString>(Property->getOperand(0));
    const auto *Value = dyn_cast_or_null<ConstantAsMetadata>(Property->getOperand(1));
    const auto *Enabled = Value ? dyn_cast<ConstantInt>(Value->getValue()) : nullptr;
    if (Name && Name->getString() == "llvm.loop.vectorize.enable" &&
        Enabled && Enabled->isOne())
      return true;
  }
  return false;
}

void buildPageSliceLoop(Function &F, const PageSliceLoop &Shape) {
  Module &M = *F.getParent();
  LLVMContext &C = M.getContext();
  Type *I32 = Type::getInt32Ty(C);
  Type *I64 = Type::getInt64Ty(C);
  Type *Void = Type::getVoidTy(C);
  FunctionType *WriteSliceTy = FunctionType::get(I32, {I64, I32, I32}, false);
  FunctionType *RwSliceTy = FunctionType::get(I32, {I64, I64, I32, I32}, false);
  FunctionType *LoadTy = FunctionType::get(I32, {I64}, false);
  FunctionType *StoreTy = FunctionType::get(Void, {I64, I32}, false);
  FunctionCallee Slice = Shape.ReadWrite
      ? addWasmImport(M, "__kwfex_auto_page_slice_rw_span", "kwfex_guestva_raw", "page_slice_rw_span", RwSliceTy)
      : addWasmImport(M, "__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw", "page_slice_write_span", WriteSliceTy);
  FunctionCallee RawLoad = Shape.ReadWrite
      ? addWasmImport(M, "__kwfex_auto_backing_load_u32", "kwfex_backing_raw", "load_u32", LoadTy)
      : FunctionCallee();
  FunctionCallee RawStore = addWasmImport(M, "__kwfex_auto_backing_store_u32",
                                          "kwfex_backing_raw", "store_u32", StoreTy);

  F.deleteBody();
  BasicBlock *Entry = BasicBlock::Create(C, "entry", &F);
  BasicBlock *Outer = BasicBlock::Create(C, "page.chunk.header", &F);
  BasicBlock *Request = BasicBlock::Create(C, "page.chunk.request", &F);
  BasicBlock *SliceRequest = BasicBlock::Create(C, "page.chunk.slice.request", &F);
  BasicBlock *FastInit = BasicBlock::Create(C, "page.chunk.fast", &F);
  BasicBlock *InnerHeader = BasicBlock::Create(C, "page.chunk.inner.header", &F);
  BasicBlock *InnerBody = BasicBlock::Create(C, "page.chunk.inner.body", &F);
  BasicBlock *ChunkDone = BasicBlock::Create(C, "page.chunk.done", &F);
  BasicBlock *Fallback = BasicBlock::Create(C, "page.chunk.checked.fallback", &F);
  BasicBlock *Exit = BasicBlock::Create(C, "page.chunk.exit", &F);

  IRBuilder<> B(Entry);
  auto *OffsetArray = ArrayType::get(I64, Shape.ReadWrite ? 2 : 1);
  AllocaInst *Offsets = B.CreateAlloca(OffsetArray, nullptr, "page.slice.offsets");
  Value *OutOffsetPtr = B.CreatePtrToInt(Offsets, I32, "page.slice.offset.ptr32");
  B.CreateBr(Outer);

  B.SetInsertPoint(Outer);
  PHINode *Index = B.CreatePHI(I32, 3, "page.chunk.index");
  Index->addIncoming(ConstantInt::get(I32, 0), Entry);
  Value *More = B.CreateICmpULT(Index, Shape.Count, "page.chunk.more");
  B.CreateCondBr(More, Request, Exit);

  B.SetInsertPoint(Request);
  Value *Remaining = B.CreateSub(Shape.Count, Index, "page.chunk.remaining");
  Value *AtMostSpan = B.CreateSelect(B.CreateICmpUGT(Remaining, ConstantInt::get(I32, 16384)),
                                     ConstantInt::get(I32, 16384), Remaining, "page.chunk.cap");
  Value *MaxBytes = B.CreateShl(AtMostSpan, ConstantInt::get(I32, 2), "page.chunk.max_bytes");
  Value *Index64 = Shape.SignedIndex
      ? B.CreateSExt(Index, I64, "page.chunk.index64")
      : B.CreateZExt(Index, I64, "page.chunk.index64");
  Value *ByteOffset = B.CreateShl(Index64, ConstantInt::get(I64, 2), "page.chunk.byte_offset");
  auto HasWrapped = [&B, &Shape, ByteOffset, I64](Value *Base, Value *Address,
                                             const Twine &Name) {
    if (!Shape.SignedIndex) return B.CreateICmpULT(Address, Base, Name);
    Value *Negative = B.CreateICmpSLT(ByteOffset, ConstantInt::get(I64, 0),
                                      Name + ".negative_offset");
    Value *Underflow = B.CreateICmpUGT(Address, Base, Name + ".underflow");
    Value *Overflow = B.CreateICmpULT(Address, Base, Name + ".overflow");
    return B.CreateSelect(Negative, Underflow, Overflow, Name);
  };
  auto *DstBase = cast<Instruction>(B.CreatePtrToInt(Shape.Dst, I64, "page.chunk.dst.base"));
  DstBase->setMetadata("kwfex.guestva.page_slice",
                       MDNode::get(C, ArrayRef<Metadata *>()));
  Value *DstVA = B.CreateAdd(DstBase, ByteOffset, "page.chunk.dst.va");
  Value *SliceBytes = nullptr;
  Value *SrcVA = nullptr;
  if (Shape.ReadWrite) {
    auto *SrcBase = cast<Instruction>(B.CreatePtrToInt(Shape.Src, I64, "page.chunk.src.base"));
    SrcBase->setMetadata("kwfex.guestva.page_slice",
                         MDNode::get(C, ArrayRef<Metadata *>()));
    SrcVA = B.CreateAdd(SrcBase, ByteOffset, "page.chunk.src.va");
    Value *DstWrapped = HasWrapped(DstBase, DstVA, "page.chunk.dst.wrapped");
    Value *SrcWrapped = HasWrapped(SrcBase, SrcVA, "page.chunk.src.wrapped");
    B.CreateCondBr(B.CreateOr(DstWrapped, SrcWrapped), Fallback, SliceRequest);
  } else {
    Value *DstWrapped = HasWrapped(DstBase, DstVA, "page.chunk.dst.wrapped");
    B.CreateCondBr(DstWrapped, Fallback, SliceRequest);
  }

  B.SetInsertPoint(SliceRequest);
  if (Shape.ReadWrite) {
    SliceBytes = B.CreateCall(Slice, {DstVA, SrcVA, MaxBytes, OutOffsetPtr}, "page.chunk.rw.bytes");
  } else {
    SliceBytes = B.CreateCall(Slice, {DstVA, MaxBytes, OutOffsetPtr}, "page.chunk.write.bytes");
  }
  Value *BoundedBytes = B.CreateSelect(B.CreateICmpULE(SliceBytes, MaxBytes), SliceBytes,
                                       ConstantInt::get(I32, 0), "page.chunk.bounded.bytes");
  Value *WholeElements = B.CreateLShr(BoundedBytes, ConstantInt::get(I32, 2),
                                      "page.chunk.whole.elements");
  B.CreateCondBr(B.CreateICmpUGT(WholeElements, ConstantInt::get(I32, 0)), FastInit, Fallback);

  B.SetInsertPoint(FastInit);
  Value *DstOffsetsPtr = B.CreateInBoundsGEP(OffsetArray, Offsets,
      {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0)}, "page.chunk.dst.offset.ptr");
  Value *DstOff = B.CreateLoad(I64, DstOffsetsPtr, "page.chunk.dst.offset");
  Value *SrcOff = nullptr;
  if (Shape.ReadWrite) {
    Value *SrcOffsetsPtr = B.CreateInBoundsGEP(OffsetArray, Offsets,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, 1)}, "page.chunk.src.offset.ptr");
    SrcOff = B.CreateLoad(I64, SrcOffsetsPtr, "page.chunk.src.offset");
  }
  Value *ChunkElems = WholeElements;
  B.CreateBr(InnerHeader);

  B.SetInsertPoint(InnerHeader);
  PHINode *InnerIndex = B.CreatePHI(I32, 2, "page.chunk.inner.index");
  InnerIndex->addIncoming(ConstantInt::get(I32, 0), FastInit);
  Value *InnerMore = B.CreateICmpULT(InnerIndex, ChunkElems, "page.chunk.inner.more");
  B.CreateCondBr(InnerMore, InnerBody, ChunkDone);

  B.SetInsertPoint(InnerBody);
  Value *InnerIndex64 = B.CreateZExt(InnerIndex, I64, "page.chunk.inner.index64");
  Value *InnerByteOffset = B.CreateShl(InnerIndex64, ConstantInt::get(I64, 2), "page.chunk.inner.byte_offset");
  Value *RawDst = B.CreateAdd(DstOff, InnerByteOffset, "page.chunk.raw.dst");
  Value *StoreValue = Shape.Scalar;
  if (Shape.ReadWrite) {
    Value *RawSrc = B.CreateAdd(SrcOff, InnerByteOffset, "page.chunk.raw.src");
    Value *Loaded = B.CreateCall(RawLoad, {RawSrc}, "page.chunk.raw.load");
    StoreValue = B.CreateXor(Loaded, Shape.Scalar, "page.chunk.raw.xor");
  }
  B.CreateCall(RawStore, {RawDst, StoreValue});
  Value *NextInner = B.CreateAdd(InnerIndex, ConstantInt::get(I32, 1), "page.chunk.inner.next");
  B.CreateBr(InnerHeader);
  setLoopVectorization(InnerBody->getTerminator(), true);
  InnerIndex->addIncoming(NextInner, InnerBody);

  B.SetInsertPoint(ChunkDone);
  Value *AfterChunk = B.CreateAdd(Index, ChunkElems, "page.chunk.after");
  B.CreateBr(Outer);
  Index->addIncoming(AfterChunk, ChunkDone);

  B.SetInsertPoint(Fallback);
  Value *FallbackIndex64 = Shape.SignedIndex
      ? B.CreateSExt(Index, I64, "page.chunk.checked.index64")
      : B.CreateZExt(Index, I64, "page.chunk.checked.index64");
  Value *FallbackDst = B.CreateGEP(Type::getInt32Ty(C), Shape.Dst, FallbackIndex64,
                                   "page.chunk.checked.dst");
  Value *FallbackValue = Shape.Scalar;
  if (Shape.ReadWrite) {
    Value *FallbackSrc = B.CreateGEP(Type::getInt32Ty(C), Shape.Src, FallbackIndex64,
                                     "page.chunk.checked.src");
    Value *Loaded = B.CreateLoad(I32, FallbackSrc, "page.chunk.checked.load");
    FallbackValue = B.CreateXor(Loaded, Shape.Scalar, "page.chunk.checked.xor");
  }
  B.CreateStore(FallbackValue, FallbackDst);
  Value *AfterOne = B.CreateAdd(Index, ConstantInt::get(I32, 1), "page.chunk.checked.next");
  B.CreateBr(Outer);
  Index->addIncoming(AfterOne, Fallback);

  B.SetInsertPoint(Exit);
  B.CreateRetVoid();
}

void buildNestedPageSliceLoop(Function &F, const NestedPageSliceLoop &Shape,
                              bool VectorizableBacking,
                              bool PackedByteU32Candidate) {
  Module &M = *F.getParent();
  LLVMContext &C = M.getContext();
  SmallVector<CallBase *, 8> OriginalCalls;
  for (Instruction &I : instructions(F))
    if (auto *Call = dyn_cast<CallBase>(&I)) OriginalCalls.push_back(Call);
  Type *I32 = Type::getInt32Ty(C);
  Type *I64 = Type::getInt64Ty(C);
  Type *Void = Type::getVoidTy(C);
  FunctionType *WriteSliceTy = FunctionType::get(I32, {I64, I32, I32}, false);
  FunctionType *RwSliceTy = FunctionType::get(I32, {I64, I64, I32, I32}, false);
  const bool MixedWidth = Shape.Src.valid() &&
      Shape.Dst.ElementBytes != Shape.Src.ElementBytes;
  FunctionCallee ReadSlice = (Shape.ReadOnly || Shape.Src.valid() || Shape.ReadsDst)
      ? addWasmImport(M, "__kwfex_auto_page_slice_read_span", "kwfex_guestva_raw",
                      "page_slice_read_span", WriteSliceTy)
      : FunctionCallee();
  FunctionCallee WriteSlice = !Shape.ReadOnly && MixedWidth
      ? addWasmImport(M, "__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw",
                      "page_slice_write_span", WriteSliceTy)
      : FunctionCallee();
  FunctionCallee Slice = Shape.ReadOnly
      ? ReadSlice
      : (!Shape.Src.valid()
             ? addWasmImport(M, "__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw",
                             "page_slice_write_span", WriteSliceTy)
             : addWasmImport(M, "__kwfex_auto_page_slice_rw_span", "kwfex_guestva_raw",
                             "page_slice_rw_span", RwSliceTy));
  auto RawImportName = [](StringRef Prefix, unsigned Bytes) -> std::string {
    return (Twine(Prefix) + Twine(Bytes * 8)).str();
  };
  DenseMap<LoadInst *, FunctionCallee> RawLoads;
  if (!VectorizableBacking) {
    for (LoadInst *Load : Shape.Loads) {
      unsigned Bytes = guestAccessBytes(Load->getType());
      Type *HelperValueTy = Bytes <= 4 ? I32 : I64;
      FunctionType *LoadTy = FunctionType::get(HelperValueTy, {I64}, false);
      std::string Name = RawImportName("load_u", Bytes);
      RawLoads[Load] = addWasmImport(
          M, "__kwfex_auto_backing_" + Name, "kwfex_backing_raw", Name,
          LoadTy);
    }
  }
  FunctionCallee RawStore;
  Type *RawStoreValueTy = nullptr;
  if (!VectorizableBacking && Shape.Store) {
    Type *StoreValueTy = Shape.Store->getValueOperand()->getType();
    unsigned Bytes = guestAccessBytes(StoreValueTy);
    RawStoreValueTy = Bytes <= 4 ? I32 : I64;
    FunctionType *StoreTy = FunctionType::get(Void, {I64, RawStoreValueTy}, false);
    std::string Name = RawImportName("store_u", Bytes);
    RawStore = addWasmImport(M, "__kwfex_auto_backing_" + Name,
                             "kwfex_backing_raw", Name, StoreTy);
  }

  BasicBlock *Header = Shape.Header;
  BasicBlock *Preheader = Shape.Preheader;
  BasicBlock *Exit = Shape.Exit;
  BasicBlock *Check = BasicBlock::Create(C, "page.slice.inner.check", &F, Header);
  BasicBlock *CacheCheck = BasicBlock::Create(C, "page.slice.inner.cache.check", &F, Header);
  BasicBlock *CacheUse = BasicBlock::Create(C, "page.slice.inner.cache.use", &F, Header);
  BasicBlock *SliceRequest = BasicBlock::Create(C, "page.slice.inner.request", &F, Header);
  BasicBlock *ReadSliceCheck = (Shape.ReadOnly || Shape.ReadsDst || MixedWidth)
      ? BasicBlock::Create(C, "page.slice.inner.read.check", &F, Header)
      : nullptr;
  BasicBlock *FastInit = BasicBlock::Create(C, "page.slice.inner.fast.init", &F, Header);
  // FastInit merges a cache hit with fresh slice validation. Keep a separate
  // single-predecessor block as the vector loop preheader so invariant private
  // descriptor loads can move there, after either path has validated the span.
  BasicBlock *FastLoopPreheader = BasicBlock::Create(
      C, "page.slice.inner.fast.preheader", &F, Header);
  BasicBlock *FastHeader = BasicBlock::Create(C, "page.slice.inner.fast.header", &F, Header);
  BasicBlock *FastBody = BasicBlock::Create(C, "page.slice.inner.fast.body", &F, Header);
  BasicBlock *FastDone = BasicBlock::Create(C, "page.slice.inner.fast.done", &F, Header);
  BasicBlock *Ready = BasicBlock::Create(C, "page.slice.inner.ready", &F, Header);

  IRBuilder<> EntryBuilder(&*F.getEntryBlock().getFirstInsertionPt());
  ArrayType *OffsetArray = ArrayType::get(I64, 5);
  AllocaInst *Offsets = EntryBuilder.CreateAlloca(OffsetArray, nullptr,
                                                   "page.slice.inner.offsets");
  Value *OutOffsetPtr = EntryBuilder.CreatePtrToInt(
      Offsets, I32, "page.slice.inner.offset.ptr32");
  ArrayType *CacheArrayType = ArrayType::get(I64, 6);
  AllocaInst *SpanCache = EntryBuilder.CreateAlloca(
      CacheArrayType, nullptr, "page.slice.inner.span.cache");
  auto CacheField = [&](IRBuilder<> &Builder, unsigned Index) -> Value * {
    return Builder.CreateInBoundsGEP(
        CacheArrayType, SpanCache,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, Index)},
        "page.slice.inner.cache.field");
  };
  for (unsigned Field = 0; Field != 6; ++Field)
    EntryBuilder.CreateStore(ConstantInt::get(I64, 0),
                             CacheField(EntryBuilder, Field));
  for (CallBase *Call : OriginalCalls) {
    IRBuilder<> InvalidateBuilder(Call);
    InvalidateBuilder.CreateStore(ConstantInt::get(I64, 0),
                                  CacheField(InvalidateBuilder, 5));
  }

  DenseMap<PHINode *, PHINode *> StatePhis;
  IRBuilder<> CheckBuilder(Check);
  for (PHINode *Phi : Shape.Phis) {
    PHINode *State = CheckBuilder.CreatePHI(Phi->getType(), 3,
                                             Phi->getName() + ".page.state");
    StatePhis[Phi] = State;
    State->addIncoming(Phi->getIncomingValue(Phi->getBasicBlockIndex(Preheader)),
                       Preheader);
  }
  PHINode *CounterState = StatePhis.lookup(Shape.Counter);
  DenseMap<Value *, Value *> TripClones;
  Value *TripBound = cloneTripExpression(Shape.Bound, *Shape.L, CheckBuilder,
                                         TripClones);
  Value *TripInit = Shape.Initial
      ? cloneTripExpression(Shape.Initial, *Shape.L, CheckBuilder, TripClones)
      : ConstantInt::get(CounterState->getType(), 0);
  Value *Remaining = Shape.CountsDown
      ? static_cast<Value *>(CounterState)
      : CheckBuilder.CreateSub(TripBound, CounterState,
                               "page.slice.inner.remaining");
  Value *HasRemaining = Shape.CountsDown
      ? CheckBuilder.CreateICmpNE(CounterState,
                                  ConstantInt::get(CounterState->getType(), 0),
                                  "page.slice.inner.has.remaining")
      : (Shape.SignedBound
             ? CheckBuilder.CreateICmpSLT(CounterState, TripBound,
                                          "page.slice.inner.has.remaining")
             : CheckBuilder.CreateICmpULT(CounterState, TripBound,
                                          "page.slice.inner.has.remaining"));
  Value *NonzeroTripSeed = Shape.SignedBound
      ? CheckBuilder.CreateICmpSGT(TripBound, TripInit,
                                   "page.slice.inner.positive.trip.bound")
      : CheckBuilder.CreateICmpNE(
            TripBound, ConstantInt::get(TripBound->getType(), 0),
            "page.slice.inner.nonzero.trip.seed");

  auto *CounterTy = cast<IntegerType>(CounterState->getType());
  const unsigned MaxElementBytes = Shape.Src.valid() &&
      Shape.Src.ElementBytes > Shape.Dst.ElementBytes
          ? Shape.Src.ElementBytes : Shape.Dst.ElementBytes;
  const unsigned MaxChunkElems = 65536u / MaxElementBytes;
  Value *Cap = ConstantInt::get(CounterTy, MaxChunkElems);
  Value *CappedElems = CheckBuilder.CreateSelect(
      CheckBuilder.CreateICmpUGT(Remaining, Cap), Cap, Remaining,
      "page.slice.inner.capped.elements");
  Value *CappedI32 = CounterTy->getBitWidth() == 32
      ? CappedElems : CheckBuilder.CreateTrunc(CappedElems, I32,
                                                "page.slice.inner.capped.i32");
  Value *RowMaxBytes = CheckBuilder.CreateMul(
      CappedI32, ConstantInt::get(I32, MaxElementBytes),
      "page.slice.inner.row.max.bytes");
  Value *DstRequestBytes = CheckBuilder.CreateMul(
      CappedI32, ConstantInt::get(I32, Shape.Dst.ElementBytes),
      "page.slice.inner.dst.request.bytes");
  Value *SrcRequestBytes = Shape.Src.valid()
      ? CheckBuilder.CreateMul(
            CappedI32, ConstantInt::get(I32, Shape.Src.ElementBytes),
            "page.slice.inner.src.request.bytes")
      : nullptr;
  Value *MaxSpanBytes = ConstantInt::get(I32, 65536);
  // For equal-width streams, ask the span helper for the whole bounded
  // 16-page window. FastInit still clamps execution to RowMaxBytes, while
  // FastDone retains the validated remainder for the next contiguous row.
  // Mixed-width streams keep their exact per-row probes below because their
  // independently scaled source/destination offsets are validated separately.
  Value *SpanRequestBytes = MixedWidth ? RowMaxBytes : MaxSpanBytes;

  Value *DstPointer = guestStreamPointerAtState(Shape.Dst, StatePhis,
                                                 Shape.Counter, CheckBuilder);
  Value *DstVA = CheckBuilder.CreatePtrToInt(DstPointer, I64,
                                              "page.slice.inner.dst.va");
  cast<Instruction>(DstVA)->setMetadata(
      "kwfex.guestva.page_slice", MDNode::get(C, ArrayRef<Metadata *>()));
  Value *SrcVA = nullptr;
  if (Shape.Src.valid()) {
    Value *SrcPointer = guestStreamPointerAtState(Shape.Src, StatePhis,
                                                   Shape.Counter, CheckBuilder);
    SrcVA = CheckBuilder.CreatePtrToInt(SrcPointer, I64,
                                        "page.slice.inner.src.va");
    cast<Instruction>(SrcVA)->setMetadata(
        "kwfex.guestva.page_slice", MDNode::get(C, ArrayRef<Metadata *>()));
  }
  CheckBuilder.CreateCondBr(NonzeroTripSeed, Ready, Header);
  IRBuilder<> ReadyBuilder(Ready);
  ReadyBuilder.CreateCondBr(HasRemaining, CacheCheck, Exit);
  for (auto &Pair : Shape.LiveOutBackPhis)
    Pair.first->addIncoming(StatePhis.lookup(Pair.second), Ready);
  DenseMap<PHINode *, PHINode *> ExitBridges;
  for (auto &Pair : Shape.MergeLiveOutBackPhis) {
    PHINode *MergePhi = Pair.first;
    PHINode *OwnerPhi = Pair.second;
    PHINode *&Bridge = ExitBridges[OwnerPhi];
    if (!Bridge) {
      Value *BackVal = OwnerPhi->getIncomingValue(
          OwnerPhi->getBasicBlockIndex(Header));
      Bridge = PHINode::Create(OwnerPhi->getType(), 2,
                               OwnerPhi->getName() + ".page.exit.lcssa",
                               Exit->begin());
      Bridge->addIncoming(BackVal, Header);
      Bridge->addIncoming(StatePhis.lookup(OwnerPhi), Ready);
    }
    for (unsigned k = 0; k != MergePhi->getNumIncomingValues(); ++k)
      if (MergePhi->getIncomingBlock(k) == Exit)
        MergePhi->setIncomingValue(k, Bridge);
  }

  IRBuilder<> CacheCheckBuilder(CacheCheck);
  Value *CachedValid = CacheCheckBuilder.CreateLoad(
      I64, CacheField(CacheCheckBuilder, 5), "page.slice.inner.cache.valid");
  Value *CachedDstVA = CacheCheckBuilder.CreateLoad(
      I64, CacheField(CacheCheckBuilder, 0), "page.slice.inner.cache.next.dst.va");
  Value *CachedSrcVA = CacheCheckBuilder.CreateLoad(
      I64, CacheField(CacheCheckBuilder, 1), "page.slice.inner.cache.next.src.va");
  Value *CachedDstOffset = CacheCheckBuilder.CreateLoad(
      I64, CacheField(CacheCheckBuilder, 2), "page.slice.inner.cache.next.dst.offset");
  Value *CachedSrcOffset = CacheCheckBuilder.CreateLoad(
      I64, CacheField(CacheCheckBuilder, 3), "page.slice.inner.cache.next.src.offset");
  Value *CachedBytes64 = CacheCheckBuilder.CreateLoad(
      I64, CacheField(CacheCheckBuilder, 4), "page.slice.inner.cache.bytes");
  Value *CachedBytes = CacheCheckBuilder.CreateTrunc(
      CachedBytes64, I32, "page.slice.inner.cache.bytes.i32");
  Value *CacheValid = CacheCheckBuilder.CreateICmpEQ(
      CachedValid, ConstantInt::get(I64, 1), "page.slice.inner.cache.is.valid");
  Value *CacheHasElement = CacheCheckBuilder.CreateICmpUGE(
      CachedBytes64, ConstantInt::get(I64, Shape.Dst.ElementBytes),
      "page.slice.inner.cache.has.element");
  Value *CacheDstMatches = CacheCheckBuilder.CreateICmpEQ(
      CachedDstVA, DstVA, "page.slice.inner.cache.dst.matches");
  Value *CacheValidAndHasElement = CacheCheckBuilder.CreateAnd(
      CacheValid, CacheHasElement, "page.slice.inner.cache.valid.and.has.element");
  Value *CacheMatches = CacheCheckBuilder.CreateAnd(
      CacheValidAndHasElement, CacheDstMatches,
      "page.slice.inner.cache.dst.valid");
  if (Shape.Src.valid()) {
    Value *CacheSrcMatches = CacheCheckBuilder.CreateICmpEQ(
        CachedSrcVA, SrcVA, "page.slice.inner.cache.src.matches");
    CacheMatches = CacheCheckBuilder.CreateAnd(
        CacheMatches, CacheSrcMatches, "page.slice.inner.cache.streams.match");
  }
  if (MixedWidth || Shape.ReadOnly)
    CacheMatches = ConstantInt::getFalse(C);
  // A cache entry is consumed only for this exact next guest address. Clear
  // it before either edge so a rejected new span cannot leave stale authority.
  CacheCheckBuilder.CreateStore(ConstantInt::get(I64, 0),
                                CacheField(CacheCheckBuilder, 5));
  CacheCheckBuilder.CreateCondBr(CacheMatches, CacheUse, SliceRequest);

  IRBuilder<> CacheUseBuilder(CacheUse);
  Value *CachedDstOut = CacheUseBuilder.CreateInBoundsGEP(
      OffsetArray, Offsets,
      {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0)},
      "page.slice.inner.cache.dst.out");
  CacheUseBuilder.CreateStore(CachedDstOffset, CachedDstOut);
  if (Shape.Src.valid()) {
    Value *CachedSrcOut = CacheUseBuilder.CreateInBoundsGEP(
        OffsetArray, Offsets,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, 1)},
        "page.slice.inner.cache.src.out");
    CacheUseBuilder.CreateStore(CachedSrcOffset, CachedSrcOut);
  }
  CacheUseBuilder.CreateBr(FastInit);

  IRBuilder<> SliceBuilder(SliceRequest);
  if (Shape.ReadOnly || Shape.ReadsDst || MixedWidth) {
    const unsigned InitializedOffsets = Shape.ReadOnly ? 2 : (MixedWidth ? 5 : 3);
    for (unsigned Index = 0; Index < InitializedOffsets; ++Index) {
      Value *OffsetOut = SliceBuilder.CreateInBoundsGEP(
          OffsetArray, Offsets,
          {ConstantInt::get(I32, 0), ConstantInt::get(I32, Index)},
          "page.slice.inner.offset.out.init.ptr");
      SliceBuilder.CreateStore(ConstantInt::get(I64, 0), OffsetOut);
    }
  }
  Value *SliceBytes = Shape.ReadOnly
      ? SliceBuilder.CreateCall(Slice, {DstVA, SpanRequestBytes, OutOffsetPtr},
                                "page.slice.inner.read.bytes")
      : (Shape.Src.valid()
             ? SliceBuilder.CreateCall(Slice, {DstVA, SrcVA, SpanRequestBytes, OutOffsetPtr},
                                       "page.slice.inner.rw.bytes")
             : SliceBuilder.CreateCall(Slice, {DstVA, SpanRequestBytes, OutOffsetPtr},
                                       "page.slice.inner.write.bytes"));
  Value *BoundedBytes = SliceBuilder.CreateSelect(
      SliceBuilder.CreateICmpULE(SliceBytes,
                                 Shape.ReadOnly ? SpanRequestBytes : MaxSpanBytes),
      SliceBytes,
      ConstantInt::get(I32, 0), "page.slice.inner.bounded.bytes");
  Value *FastSpanBytes = nullptr;
  if (Shape.ReadOnly) {
    SliceBuilder.CreateCondBr(
        SliceBuilder.CreateICmpUGT(BoundedBytes, ConstantInt::get(I32, 0),
                                   "page.slice.inner.first.read.accepted"),
        ReadSliceCheck, Header);
    IRBuilder<> ReadSliceBuilder(ReadSliceCheck);
    FastSpanBytes = BoundedBytes;
    if (Shape.Src.valid()) {
      Value *SrcOut = ReadSliceBuilder.CreateInBoundsGEP(
          OffsetArray, Offsets,
          {ConstantInt::get(I32, 0), ConstantInt::get(I32, 1)},
          "page.slice.inner.second.read.offset.out");
      Value *SrcOut32 = ReadSliceBuilder.CreatePtrToInt(
          SrcOut, I32, "page.slice.inner.second.read.offset.out.ptr32");
      Value *SrcBytes = ReadSliceBuilder.CreateCall(
          ReadSlice, {SrcVA, SpanRequestBytes, SrcOut32},
          "page.slice.inner.second.read.bytes");
      Value *SrcBounded = ReadSliceBuilder.CreateSelect(
          ReadSliceBuilder.CreateICmpULE(
              SrcBytes, SpanRequestBytes,
              "page.slice.inner.second.read.bytes.in.range"),
          SrcBytes, ConstantInt::get(I32, 0),
          "page.slice.inner.second.read.bounded.bytes");
      Value *FirstElements = ReadSliceBuilder.CreateUDiv(
          BoundedBytes, ConstantInt::get(I32, Shape.Dst.ElementBytes),
          "page.slice.inner.first.read.elements");
      Value *SecondElements = ReadSliceBuilder.CreateUDiv(
          SrcBounded, ConstantInt::get(I32, Shape.Src.ElementBytes),
          "page.slice.inner.second.read.elements");
      Value *Elements = ReadSliceBuilder.CreateSelect(
          ReadSliceBuilder.CreateICmpULT(FirstElements, SecondElements),
          FirstElements, SecondElements,
          "page.slice.inner.min.read.elements");
      FastSpanBytes = ReadSliceBuilder.CreateMul(
          Elements, ConstantInt::get(I32, MaxElementBytes),
          "page.slice.inner.read.usable.bytes");
    }
    ReadSliceBuilder.CreateCondBr(
        ReadSliceBuilder.CreateICmpUGT(FastSpanBytes, ConstantInt::get(I32, 0),
                                       "page.slice.inner.read.span.accepted"),
        FastInit, Header);
  } else if (Shape.ReadsDst || MixedWidth) {
    // Reject write/RW permissions and physical aliasing before asking whether
    // dst is readable. A rejected slice must go straight to checked fallback.
    SliceBuilder.CreateCondBr(
        SliceBuilder.CreateICmpUGT(BoundedBytes, ConstantInt::get(I32, 0),
                                   "page.slice.inner.write.slice.accepted"),
        ReadSliceCheck, Header);

    IRBuilder<> ReadSliceBuilder(ReadSliceCheck);
    if (MixedWidth) {
      auto OffsetPointer = [&](unsigned Index, const Twine &Name) -> Value * {
        return ReadSliceBuilder.CreateInBoundsGEP(
            OffsetArray, Offsets,
            {ConstantInt::get(I32, 0), ConstantInt::get(I32, Index)}, Name);
      };
      Value *DstWriteOut = OffsetPointer(2, "page.slice.inner.dst.exact.write.out");
      Value *SrcReadOut = OffsetPointer(3, "page.slice.inner.src.exact.read.out");
      Value *DstWriteOut32 = ReadSliceBuilder.CreatePtrToInt(
          DstWriteOut, I32, "page.slice.inner.dst.exact.write.out.ptr32");
      Value *SrcReadOut32 = ReadSliceBuilder.CreatePtrToInt(
          SrcReadOut, I32, "page.slice.inner.src.exact.read.out.ptr32");
      Value *DstWriteBytes = ReadSliceBuilder.CreateCall(
          WriteSlice, {DstVA, DstRequestBytes, DstWriteOut32},
          "page.slice.inner.dst.exact.write.bytes");
      Value *SrcReadBytes = ReadSliceBuilder.CreateCall(
          ReadSlice, {SrcVA, SrcRequestBytes, SrcReadOut32},
          "page.slice.inner.src.exact.read.bytes");
      auto Bounded = [&](Value *Bytes, Value *Limit, const Twine &Name) {
        return ReadSliceBuilder.CreateSelect(
            ReadSliceBuilder.CreateICmpULE(Bytes, Limit, Name + ".in.range"),
            Bytes, ConstantInt::get(I32, 0), Name);
      };
      Value *DstWriteBounded = Bounded(
          DstWriteBytes, DstRequestBytes, "page.slice.inner.dst.write.bounded");
      Value *SrcReadBounded = Bounded(
          SrcReadBytes, SrcRequestBytes, "page.slice.inner.src.read.bounded");
      Value *DstWriteAliasOut = OffsetPointer(0, "page.slice.inner.dst.rw.offset.ptr");
      Value *SrcAliasOut = OffsetPointer(1, "page.slice.inner.src.rw.offset.ptr");
      Value *DstWriteAlias = ReadSliceBuilder.CreateLoad(
          I64, DstWriteAliasOut, "page.slice.inner.dst.rw.backing");
      Value *DstWriteExact = ReadSliceBuilder.CreateLoad(
          I64, DstWriteOut, "page.slice.inner.dst.write.backing");
      Value *SrcAlias = ReadSliceBuilder.CreateLoad(
          I64, SrcAliasOut, "page.slice.inner.src.rw.backing");
      Value *SrcExact = ReadSliceBuilder.CreateLoad(
          I64, SrcReadOut, "page.slice.inner.src.read.backing");
      Value *OffsetsAgree = ReadSliceBuilder.CreateAnd(
          ReadSliceBuilder.CreateICmpEQ(DstWriteAlias, DstWriteExact),
          ReadSliceBuilder.CreateICmpEQ(SrcAlias, SrcExact),
          "page.slice.inner.exact.rw.offsets.agree");
      Value *ReadDstBounded = nullptr;
      if (Shape.ReadsDst) {
        Value *DstReadOut = OffsetPointer(4, "page.slice.inner.dst.read.out");
        Value *DstReadOut32 = ReadSliceBuilder.CreatePtrToInt(
            DstReadOut, I32, "page.slice.inner.dst.read.out.ptr32");
        Value *DstReadBytes = ReadSliceBuilder.CreateCall(
            ReadSlice, {DstVA, DstRequestBytes, DstReadOut32},
            "page.slice.inner.dst.read.bytes");
        ReadDstBounded = Bounded(
            DstReadBytes, DstRequestBytes,
            "page.slice.inner.dst.read.bounded");
        Value *DstReadBacking = ReadSliceBuilder.CreateLoad(
            I64, DstReadOut, "page.slice.inner.dst.read.backing");
        OffsetsAgree = ReadSliceBuilder.CreateAnd(
            OffsetsAgree,
            ReadSliceBuilder.CreateICmpEQ(DstWriteExact, DstReadBacking),
            "page.slice.inner.dst.read.write.offsets.agree");
      }
      Value *AliasElems = ReadSliceBuilder.CreateUDiv(
          BoundedBytes, ConstantInt::get(I32, MaxElementBytes),
          "page.slice.inner.alias.element.capacity");
      Value *DstElems = ReadSliceBuilder.CreateUDiv(
          DstWriteBounded, ConstantInt::get(I32, Shape.Dst.ElementBytes),
          "page.slice.inner.dst.element.capacity");
      Value *SrcElems = ReadSliceBuilder.CreateUDiv(
          SrcReadBounded, ConstantInt::get(I32, Shape.Src.ElementBytes),
          "page.slice.inner.src.element.capacity");
      Value *Elements = ReadSliceBuilder.CreateSelect(
          ReadSliceBuilder.CreateICmpULT(AliasElems, DstElems), AliasElems,
          DstElems, "page.slice.inner.min.alias.dst.elements");
      Elements = ReadSliceBuilder.CreateSelect(
          ReadSliceBuilder.CreateICmpULT(Elements, SrcElems), Elements, SrcElems,
          "page.slice.inner.min.src.elements");
      if (ReadDstBounded) {
        Value *DstReadElems = ReadSliceBuilder.CreateUDiv(
            ReadDstBounded, ConstantInt::get(I32, Shape.Dst.ElementBytes),
            "page.slice.inner.dst.read.element.capacity");
        Elements = ReadSliceBuilder.CreateSelect(
            ReadSliceBuilder.CreateICmpULT(Elements, DstReadElems), Elements,
            DstReadElems, "page.slice.inner.min.dst.read.elements");
      }
      Value *ExactSpanAccepted = ReadSliceBuilder.CreateAnd(
          OffsetsAgree,
          ReadSliceBuilder.CreateICmpUGT(Elements, ConstantInt::get(I32, 0)),
          "page.slice.inner.mixed.span.accepted");
      FastSpanBytes = ReadSliceBuilder.CreateMul(
          Elements, ConstantInt::get(I32, MaxElementBytes),
          "page.slice.inner.mixed.span.bytes");
      ReadSliceBuilder.CreateCondBr(ExactSpanAccepted, FastInit, Header);
    } else {
    Value *ReadDstOffsetsPtr = ReadSliceBuilder.CreateInBoundsGEP(
        OffsetArray, Offsets,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, 2)},
        "page.slice.inner.dst.read.offset.ptr");
    Value *ReadDstOutPtr = ReadSliceBuilder.CreatePtrToInt(
        ReadDstOffsetsPtr, I32, "page.slice.inner.dst.read.out.ptr32");
    Value *ReadDstBytes = ReadSliceBuilder.CreateCall(
        ReadSlice, {DstVA, SpanRequestBytes, ReadDstOutPtr},
        "page.slice.inner.dst.read.bytes");
    Value *ReadDstBounded = ReadSliceBuilder.CreateSelect(
        ReadSliceBuilder.CreateICmpULE(ReadDstBytes, SpanRequestBytes), ReadDstBytes,
        ConstantInt::get(I32, 0), "page.slice.inner.dst.read.bounded.bytes");
    Value *DstWriteOffsetsPtr = ReadSliceBuilder.CreateInBoundsGEP(
        OffsetArray, Offsets,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0)},
        "page.slice.inner.dst.write.offset.ptr");
    Value *DstWriteBacking = ReadSliceBuilder.CreateLoad(
        I64, DstWriteOffsetsPtr, "page.slice.inner.dst.write.backing");
    Value *DstReadBacking = ReadSliceBuilder.CreateLoad(
        I64, ReadDstOffsetsPtr, "page.slice.inner.dst.read.backing");
    Value *SameDstBacking = ReadSliceBuilder.CreateICmpEQ(
        DstWriteBacking, DstReadBacking,
        "page.slice.inner.dst.read_write_same_backing");
    FastSpanBytes = ReadSliceBuilder.CreateSelect(
        SameDstBacking,
        ReadSliceBuilder.CreateSelect(
            ReadSliceBuilder.CreateICmpULT(ReadDstBounded, BoundedBytes),
            ReadDstBounded, BoundedBytes,
            "page.slice.inner.dst.read_write.bytes"),
        ConstantInt::get(I32, 0),
        "page.slice.inner.dst.read_write.validated.bytes");
    ReadSliceBuilder.CreateCondBr(
        ReadSliceBuilder.CreateICmpUGT(FastSpanBytes, ConstantInt::get(I32, 0)),
        FastInit, Header);
    }
  } else {
    SliceBuilder.CreateCondBr(
        SliceBuilder.CreateICmpUGT(BoundedBytes, ConstantInt::get(I32, 0)),
        FastInit, Header);
  }

  IRBuilder<> FastInitBuilder(FastInit);
  BasicBlock *SliceFastPred = (Shape.ReadOnly || Shape.ReadsDst || MixedWidth)
      ? ReadSliceCheck : SliceRequest;
  PHINode *SpanBytes = FastInitBuilder.CreatePHI(
      I32, 2, "page.slice.inner.available.span.bytes");
  SpanBytes->addIncoming(FastSpanBytes ? FastSpanBytes : BoundedBytes,
                         SliceFastPred);
  SpanBytes->addIncoming(CachedBytes, CacheUse);
  Value *UsableBytes = FastInitBuilder.CreateSelect(
      FastInitBuilder.CreateICmpULT(SpanBytes, RowMaxBytes), SpanBytes,
      RowMaxBytes, "page.slice.inner.usable.row.bytes");
  unsigned ElementShift = 0;
  while ((1u << ElementShift) < MaxElementBytes) ++ElementShift;
  Value *ChunkElems = FastInitBuilder.CreateLShr(
      UsableBytes, ConstantInt::get(I32, ElementShift),
      "page.slice.inner.chunk.elements");
  Value *DstOffsetsPtr = FastInitBuilder.CreateInBoundsGEP(
      OffsetArray, Offsets, {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0)},
      "page.slice.inner.dst.offset.ptr");
  Value *DstOffset = FastInitBuilder.CreateLoad(I64, DstOffsetsPtr,
                                                 "page.slice.inner.dst.offset");
  Value *SrcOffset = nullptr;
  Value *DstBackingBase = nullptr;
  Value *SrcBackingBase = nullptr;
  if (Shape.Src.valid()) {
    Value *SrcOffsetsPtr = FastInitBuilder.CreateInBoundsGEP(
        OffsetArray, Offsets,
        {ConstantInt::get(I32, 0), ConstantInt::get(I32, 1)},
        "page.slice.inner.src.offset.ptr");
    SrcOffset = FastInitBuilder.CreateLoad(I64, SrcOffsetsPtr,
                                            "page.slice.inner.src.offset");
  }
  if (VectorizableBacking) {
    PointerType *BackingPtrTy = PointerType::get(C, 2);
    auto *DstRoot = cast<Instruction>(FastInitBuilder.CreateIntToPtr(
        DstOffset, BackingPtrTy, "page.slice.inner.dst.backing.root"));
    DstRoot->setMetadata("kwfex.backing.slice.root",
                         MDNode::get(C, ArrayRef<Metadata *>()));
    DstBackingBase = DstRoot;
    if (SrcOffset) {
      auto *SrcRoot = cast<Instruction>(FastInitBuilder.CreateIntToPtr(
          SrcOffset, BackingPtrTy, "page.slice.inner.src.backing.root"));
      SrcRoot->setMetadata("kwfex.backing.slice.root",
                           MDNode::get(C, ArrayRef<Metadata *>()));
      SrcBackingBase = SrcRoot;
    }
  }
  FastInitBuilder.CreateCondBr(
      FastInitBuilder.CreateICmpUGT(ChunkElems, ConstantInt::get(I32, 0),
                                    "page.slice.inner.chunk.has.elements"),
      FastLoopPreheader, Header);

  DenseMap<PHINode *, PHINode *> FastPhis;
  IRBuilder<> FastLoopPreheaderBuilder(FastLoopPreheader);
  FastLoopPreheaderBuilder.CreateBr(FastHeader);

  IRBuilder<> FastHeaderBuilder(FastHeader);
  PHINode *FastIndex = FastHeaderBuilder.CreatePHI(I32, 2,
                                                    "page.slice.inner.index");
  FastIndex->addIncoming(ConstantInt::get(I32, 0), FastLoopPreheader);
  for (PHINode *Phi : Shape.Phis) {
    PHINode *FastPhi = FastHeaderBuilder.CreatePHI(
        Phi->getType(), 2, Phi->getName() + ".page.fast");
    FastPhis[Phi] = FastPhi;
    FastPhi->addIncoming(StatePhis.lookup(Phi), FastLoopPreheader);
  }
  if (Shape.ReadOnly) {
    // A positive chunk is guaranteed by FastInit. Use a bottom-tested loop so
    // the reduction update, rather than the header PHI, is the loop live-out.
    FastHeaderBuilder.CreateBr(FastBody);
  } else {
    Value *HasFastElement = FastHeaderBuilder.CreateICmpULT(
        FastIndex, ChunkElems, "page.slice.inner.has.fast.element");
    FastHeaderBuilder.CreateCondBr(HasFastElement, FastBody, FastDone);
  }

  const bool UseBackingBulkCopy = VectorizableBacking && Shape.BulkCopy;
  // A uniform 32-bit store loop is better represented by the backing fill
  // helper than by a vectorized per-pixel loop. The helper emits wide stores
  // (and memory.fill when the word is a repeated byte), while this loop's
  // existing write-span check remains the authority for the complete chunk.
  bool FillStateIsSimple = Shape.Counter != nullptr;
  for (PHINode *Phi : Shape.Phis)
    FillStateIsSimple &= Phi == Shape.Counter ||
                         (Shape.Dst.Phi && Phi == Shape.Dst.Phi);
  const bool UseBackingBulkFill = VectorizableBacking && !Shape.ReadOnly &&
      !Shape.Src.valid() && Shape.Loads.empty() && Shape.Store &&
      Shape.Dst.ElementBytes == 4 &&
      Shape.Store->getValueOperand()->getType()->isIntegerTy(32) &&
      Shape.L->isLoopInvariant(Shape.Store->getValueOperand()) &&
      FillStateIsSimple;
  const bool UseBackingBulkOperation = UseBackingBulkCopy || UseBackingBulkFill;
  DenseMap<Value *, Value *> ClonedValues;
  for (PHINode *Phi : Shape.Phis) ClonedValues[Phi] = FastPhis.lookup(Phi);

  // Clone only the instructions that contribute to the pixel result or to a
  // loop-carried value needed when the accepted chunk rejoins the outer loop.
  // In particular, the original latch comparison and loop-invariant private
  // trip-bound loads do not control this bounded fast loop; cloning them here
  // would repeat that work for every pixel in the page slice.
  SmallPtrSet<Instruction *, 32> FastNeeded;
  if (!UseBackingBulkCopy && !UseBackingBulkFill) {
    SmallVector<Value *, 32> FastWorklist;
    if (Shape.Store) FastWorklist.push_back(Shape.Store);
    for (PHINode *Phi : Shape.Phis)
      FastWorklist.push_back(Phi->getIncomingValue(Phi->getBasicBlockIndex(Header)));
    while (!FastWorklist.empty()) {
      Value *Candidate = FastWorklist.pop_back_val();
      auto *Inst = dyn_cast<Instruction>(Candidate);
      if (!Inst || Inst->getParent() != Header || isa<PHINode>(Inst) ||
          !FastNeeded.insert(Inst).second)
        continue;
      if (auto *Store = dyn_cast<StoreInst>(Inst)) {
        FastWorklist.push_back(Store->getValueOperand());
        continue;
      }
      if (auto *Load = dyn_cast<LoadInst>(Inst);
          Load && pointerAS(Load->getPointerOperand()) == 1)
        continue;
      for (Value *Operand : Inst->operands()) FastWorklist.push_back(Operand);
    }
    errs() << "KWFEX_GUESTVA_AUTO_HOIST_FAST_BODY fn=" << F.getName()
           << " loop=" << Header->getName()
           << " needed_ops=" << FastNeeded.size()
           << " original_ops=" << Header->size() << "\n";
  }

  IRBuilder<> FastBodyBuilder(FastBody);
  Value *RawDst = nullptr;
  Value *RawSrc = nullptr;
  Value *NextFastIndex = nullptr;
  DenseMap<PHINode *, Value *> FastBackValues;
  if (UseBackingBulkCopy || UseBackingBulkFill) {
    if (UseBackingBulkCopy) {
      Value *CopyBytes = FastBodyBuilder.CreateMul(
          FastBodyBuilder.CreateZExt(ChunkElems, I64,
                                     "page.slice.inner.copy.elements64"),
          ConstantInt::get(I64, Shape.Dst.ElementBytes),
          "page.slice.inner.copy.bytes");
      FastBodyBuilder.CreateMemCpy(DstBackingBase, Align(1), SrcBackingBase,
                                   Align(1), CopyBytes);
    } else {
      FunctionType *FillTy = FunctionType::get(
          Void, {I64, I32, I32}, false);
      FunctionCallee Fill = addWasmImport(
          M, "__kwfex_backing_raw_fill_u32", "kwfex_backing_raw",
          "fill_u32", FillTy);
      FastBodyBuilder.CreateCall(
          Fill, {DstOffset, Shape.Store->getValueOperand(), ChunkElems});
      errs() << "KWFEX_GUESTVA_AUTO_HOIST_BULK_FILL fn=" << F.getName()
             << " loop=" << Header->getName()
             << " element_bytes=4 validated_write_span=1 checked_fallback=1\n";
    }
    for (PHINode *Phi : Shape.Phis) {
      if (Phi == Shape.Counter) {
        Value *CounterStep = Phi->getType()->isIntegerTy(32)
            ? static_cast<Value *>(ChunkElems)
            : FastBodyBuilder.CreateZExt(ChunkElems, Phi->getType(),
                                         "page.slice.inner.copy.counter.step");
        Value *CounterStart = FastPhis.lookup(Phi);
        Value *CounterNext = Shape.CountsDown
            ? FastBodyBuilder.CreateSub(CounterStart, CounterStep,
                                        "page.slice.inner.copy.counter.next")
            : FastBodyBuilder.CreateAdd(CounterStart, CounterStep,
                                        "page.slice.inner.copy.counter.next");
        FastPhis.lookup(Phi)->addIncoming(CounterNext, FastBody);
      } else {
        Value *PointerNext = FastBodyBuilder.CreateGEP(
            Shape.Dst.ElementType, FastPhis.lookup(Phi), ChunkElems,
            Phi->getName() + ".page.copy.next");
        FastPhis.lookup(Phi)->addIncoming(PointerNext, FastBody);
      }
    }
    NextFastIndex = ChunkElems;
    if (UseBackingBulkCopy)
      errs() << "KWFEX_GUESTVA_AUTO_HOIST_BULK_COPY fn=" << F.getName()
             << " loop=" << Header->getName()
             << " validated_nonoverlap=1 checked_fallback=1\n";
  } else {
    Value *FastIndex64 = FastBodyBuilder.CreateZExt(
        FastIndex, I64, "page.slice.inner.index64");
    Value *DstFastByteOffset = FastBodyBuilder.CreateMul(
        FastIndex64, ConstantInt::get(I64, Shape.Dst.ElementBytes),
        "page.slice.inner.dst.byte.offset");
    if (VectorizableBacking) {
      RawDst = FastBodyBuilder.CreateInBoundsGEP(
          Shape.Dst.ElementType, DstBackingBase, FastIndex64,
          "page.slice.inner.backing.dst");
      if (SrcBackingBase)
        RawSrc = FastBodyBuilder.CreateInBoundsGEP(
            Shape.Src.ElementType, SrcBackingBase, FastIndex64,
            "page.slice.inner.backing.src");
    } else {
      RawDst = FastBodyBuilder.CreateAdd(DstOffset, DstFastByteOffset,
                                          "page.slice.inner.raw.dst");
      if (SrcOffset) {
        Value *SrcFastByteOffset = FastBodyBuilder.CreateMul(
            FastIndex64, ConstantInt::get(I64, Shape.Src.ElementBytes),
            "page.slice.inner.src.byte.offset");
        RawSrc = FastBodyBuilder.CreateAdd(SrcOffset, SrcFastByteOffset,
                                           "page.slice.inner.raw.src");
      }
    }
  }

  MDNode *DstScopeList = nullptr;
  MDNode *SrcScopeList = nullptr;
  MDNode *ParallelAccessGroup = nullptr;
  if (VectorizableBacking && !Shape.ReadOnly && !Shape.HasPrivateLutLoad &&
      !UseBackingBulkOperation)
    ParallelAccessGroup = MDNode::getDistinct(C, {});
  if (VectorizableBacking && SrcBackingBase && !Shape.ReadOnly) {
    MDBuilder MDB(C);
    MDNode *Domain = MDB.createAnonymousAliasScopeDomain(
        "kwfex validated non-overlapping page slice");
    MDNode *DstScope = MDB.createAnonymousAliasScope(Domain, "destination");
    MDNode *SrcScope = MDB.createAnonymousAliasScope(Domain, "source");
    Metadata *DstScopeItems[] = {DstScope};
    Metadata *SrcScopeItems[] = {SrcScope};
    DstScopeList = MDNode::get(C, DstScopeItems);
    SrcScopeList = MDNode::get(C, SrcScopeItems);
  }
  auto ApplyDisjointScopes = [&](Instruction *Mem, bool IsDestination) {
    if (ParallelAccessGroup)
      Mem->setMetadata(LLVMContext::MD_access_group, ParallelAccessGroup);
    if (!DstScopeList || !SrcScopeList) return;
    Mem->setMetadata(LLVMContext::MD_alias_scope,
                     IsDestination ? DstScopeList : SrcScopeList);
    Mem->setMetadata(LLVMContext::MD_noalias,
                     IsDestination ? SrcScopeList : DstScopeList);
  };
  for (Instruction &I : *Header) {
    if (UseBackingBulkCopy || UseBackingBulkFill) break;
    if (!FastNeeded.contains(&I) || isa<PHINode>(&I) ||
        &I == Header->getTerminator() ||
        isa<DbgInfoIntrinsic>(&I)) continue;
    if (auto *Load = dyn_cast<LoadInst>(&I)) {
      if (pointerAS(Load->getPointerOperand()) == 0) {
        Instruction *Clone = Load->clone();
        for (unsigned Op = 0; Op != Clone->getNumOperands(); ++Op)
          Clone->setOperand(Op, loopMappedValue(Clone->getOperand(Op), ClonedValues));
        FastBodyBuilder.Insert(Clone);
        ClonedValues[Load] = Clone;
        continue;
      }
      bool IsDstLoad = false;
      for (LoadInst *DstLoad : Shape.DstLoads)
        IsDstLoad |= DstLoad == Load;
      Value *Address = IsDstLoad ? RawDst : RawSrc;
      if (VectorizableBacking) {
        auto *BackingLoad = FastBodyBuilder.CreateLoad(
            Load->getType(), Address, Load->getName() + ".backing");
        BackingLoad->setAlignment(Load->getAlign());
        ApplyDisjointScopes(BackingLoad, IsDstLoad);
        ClonedValues[Load] = BackingLoad;
      } else {
        Value *RawValue = FastBodyBuilder.CreateCall(
            RawLoads.lookup(Load), {Address}, Load->getName() + ".backing");
        if (RawValue->getType() == Load->getType()) {
          ClonedValues[Load] = RawValue;
        } else if (Load->getType()->isFloatingPointTy()) {
          ClonedValues[Load] = FastBodyBuilder.CreateBitCast(
              RawValue, Load->getType(), Load->getName() + ".backing.bits");
        } else {
          ClonedValues[Load] = FastBodyBuilder.CreateTrunc(
              RawValue, Load->getType(), Load->getName() + ".backing.narrow");
        }
      }
      continue;
    }
    if (auto *Store = dyn_cast<StoreInst>(&I)) {
      Value *Stored = loopMappedValue(Store->getValueOperand(), ClonedValues);
      if (VectorizableBacking) {
        auto *BackingStore = FastBodyBuilder.CreateStore(Stored, RawDst);
        BackingStore->setAlignment(Store->getAlign());
        ApplyDisjointScopes(BackingStore, true);
        ClonedValues[Store] = BackingStore;
      } else {
        if (Stored->getType()->isFloatingPointTy()) {
          Stored = FastBodyBuilder.CreateBitCast(
              Stored, RawStoreValueTy, Store->getName() + ".backing.bits");
        } else if (Stored->getType() != RawStoreValueTy) {
          Stored = FastBodyBuilder.CreateZExt(
              Stored, RawStoreValueTy,
              Store->getName() + ".backing.value.extend");
        }
        CallInst *RawWrite = FastBodyBuilder.CreateCall(RawStore, {RawDst, Stored});
        ClonedValues[Store] = RawWrite;
      }
      continue;
    }
    Instruction *Clone = I.clone();
    for (unsigned Op = 0; Op != Clone->getNumOperands(); ++Op)
      Clone->setOperand(Op, loopMappedValue(Clone->getOperand(Op), ClonedValues));
    FastBodyBuilder.Insert(Clone);
    ClonedValues[&I] = Clone;
  }
  if (!UseBackingBulkOperation) {
    NextFastIndex = FastBodyBuilder.CreateAdd(
        FastIndex, ConstantInt::get(I32, 1), "page.slice.inner.index.next");
    if (Shape.ReadOnly) {
      Value *FinishedChunk = FastBodyBuilder.CreateICmpEQ(
          NextFastIndex, ChunkElems, "page.slice.inner.chunk.finished");
      FastBodyBuilder.CreateCondBr(FinishedChunk, FastDone, FastHeader);
    } else {
      FastBodyBuilder.CreateBr(FastHeader);
    }
  } else {
    FastBodyBuilder.CreateBr(FastHeader);
  }
  const bool DisableVec = UseBackingBulkOperation || Shape.HasPrivateLutLoad;
  const unsigned FastVectorWidth = DisableVec
      ? 0 : fastVectorWidth(Shape, VectorizableBacking,
                            PackedByteU32Candidate);
  setLoopVectorization(FastBody->getTerminator(), !DisableVec,
                       UseBackingBulkOperation, FastVectorWidth,
                       !DisableVec ? ParallelAccessGroup : nullptr);

  // For the bottom-tested reduction loop FastBody is the sole predecessor of
  // FastDone. Its mapped backedge values represent the completed chunk; using
  // the header PHIs here would expose the accumulator one element too early.
  for (PHINode *Phi : Shape.Phis) {
    Value *Back = Phi->getIncomingValue(Phi->getBasicBlockIndex(Header));
    if (!UseBackingBulkOperation) {
      Value *FastBack = loopMappedValue(Back, ClonedValues);
      FastBackValues[Phi] = FastBack;
      FastPhis.lookup(Phi)->addIncoming(FastBack, FastBody);
    }
    StatePhis.lookup(Phi)->addIncoming(Back, Header);
    Value *ChunkExitValue = Shape.ReadOnly
        ? FastBackValues.lookup(Phi) : static_cast<Value *>(FastPhis.lookup(Phi));
    if (Shape.ReadOnly && !ChunkExitValue)
      reject(Phi, "READ_ONLY_FAST_LOOP_MISSING_UPDATE_LIVEOUT");
    StatePhis.lookup(Phi)->addIncoming(ChunkExitValue, FastDone);
  }
  FastIndex->addIncoming(NextFastIndex, FastBody);
  IRBuilder<> FastDoneBuilder(FastDone);
  Value *ConsumedBytes = FastDoneBuilder.CreateMul(
      ChunkElems, ConstantInt::get(I32, Shape.Dst.ElementBytes),
      "page.slice.inner.cache.consumed.bytes");
  Value *ConsumedBytes64 = FastDoneBuilder.CreateZExt(
      ConsumedBytes, I64, "page.slice.inner.cache.consumed.bytes.i64");
  Value *RemainingSpanBytes = FastDoneBuilder.CreateSub(
      SpanBytes, ConsumedBytes, "page.slice.inner.cache.remaining.bytes");
  Value *HasCachedElement = FastDoneBuilder.CreateICmpUGE(
      RemainingSpanBytes, ConstantInt::get(I32, Shape.Dst.ElementBytes),
      "page.slice.inner.cache.remaining.has.element");
  auto StoreCache = [&](unsigned Index, Value *ValueToStore) {
    FastDoneBuilder.CreateStore(ValueToStore,
                                CacheField(FastDoneBuilder, Index));
  };
  StoreCache(0, FastDoneBuilder.CreateAdd(
                   DstVA, ConsumedBytes64,
                   "page.slice.inner.cache.next.dst.va.value"));
  StoreCache(1, SrcVA
      ? FastDoneBuilder.CreateAdd(SrcVA, ConsumedBytes64,
                                  "page.slice.inner.cache.next.src.va.value")
      : static_cast<Value *>(ConstantInt::get(I64, 0)));
  StoreCache(2, FastDoneBuilder.CreateAdd(
                   DstOffset, ConsumedBytes64,
                   "page.slice.inner.cache.next.dst.offset.value"));
  StoreCache(3, SrcOffset
      ? FastDoneBuilder.CreateAdd(SrcOffset, ConsumedBytes64,
                                  "page.slice.inner.cache.next.src.offset.value")
      : static_cast<Value *>(ConstantInt::get(I64, 0)));
  StoreCache(4, FastDoneBuilder.CreateZExt(
                   RemainingSpanBytes, I64,
                   "page.slice.inner.cache.remaining.bytes.i64"));
  StoreCache(5, (MixedWidth || Shape.ReadOnly)
      ? static_cast<Value *>(ConstantInt::get(I64, 0))
      : FastDoneBuilder.CreateZExt(HasCachedElement, I64,
                                    "page.slice.inner.cache.valid.i64"));
  FastDoneBuilder.CreateBr(Check);

  // The original loop body becomes the one-element checked fallback. It still
  // performs the original GuestVA accesses, so page-slice rejection preserves
  // COW, code-guard, alias, cross-page and fault-restart semantics.
  for (PHINode *Phi : Shape.Phis) {
    while (Phi->getNumIncomingValues()) Phi->removeIncomingValue(0u, false);
    // The non-positive-trip path and each rejected slice check enter the
    // checked loop body. Keep the loop state on every actual predecessor edge.
    Phi->addIncoming(StatePhis.lookup(Phi), Check);
    Phi->addIncoming(StatePhis.lookup(Phi), SliceRequest);
    if (Shape.ReadOnly || Shape.ReadsDst || MixedWidth)
      Phi->addIncoming(StatePhis.lookup(Phi), ReadSliceCheck);
    Phi->addIncoming(StatePhis.lookup(Phi), FastInit);
  }
  auto *Latch = cast<BranchInst>(Header->getTerminator());
  for (unsigned I = 0; I != 2; ++I)
    if (Latch->getSuccessor(I) == Header) Latch->setSuccessor(I, Check);
  setLoopVectorization(Latch, false, VectorizableBacking);
  auto *PreBranch = cast<BranchInst>(Preheader->getTerminator());
  PreBranch->setSuccessor(0, Check);
  if (Shape.ReadOnly) {
    PHINode *ExitPhi = Shape.ReductionExit;
    if (!ExitPhi || ExitPhi->getBasicBlockIndex(Header) < 0)
      reject(ExitPhi, "READ_ONLY_REDUCTION_EXIT_PHI_CHANGED_AFTER_MATCH");
    ExitPhi->addIncoming(StatePhis.lookup(Shape.Reduction), Ready);
  }
  errs() << "KWFEX_GUESTVA_AUTO_HOIST_SPAN fn=" << F.getName()
         << " loop=" << Header->getName()
         << " helper=" << (Shape.ReadOnly ? "page_slice_read_span"
                          : (Shape.Src.valid() ? "page_slice_rw_span"
                                               : "page_slice_write_span"))
         << " dst_width_bytes=" << Shape.Dst.ElementBytes
         << " src_width_bytes=" << (Shape.Src.valid() ? Shape.Src.ElementBytes : 0)
         << " mixed_width=" << (MixedWidth ? 1 : 0)
         << " read_only=" << (Shape.ReadOnly ? 1 : 0)
         << " write_probes=" << (Shape.ReadOnly ? 0 : 1)
         << " max_pages=16 adjacent_rows_cached=" << (MixedWidth ? 0 : 1)
         << " checked_fallback=1\n";
}

struct CondPtrStepInfo {
  PHINode *Phi = nullptr;
  unsigned ElementBytes = 0;
  bool HasRuntimeOrCondStep = false;
  SmallVector<Value *, 2> RuntimeSteps;
  SmallPtrSet<GetElementPtrInst *, 4> StepGEPs;
  SmallPtrSet<Instruction *, 8> ChainInsts;
};

struct ConditionalPageSliceLoop {
  Loop *L = nullptr;
  BasicBlock *Header = nullptr;
  BasicBlock *Preheader = nullptr;
  BasicBlock *Latch = nullptr;
  BasicBlock *Exit = nullptr;
  SmallVector<BasicBlock *, 32> BodyBlocks; // Topological order: front=Header, back=Latch
  SmallVector<PHINode *, 8> Phis;
  SmallVector<PHINode *, 4> ScalarStatePhis;
  SmallVector<CondPtrStepInfo, 4> PtrSteps;
  bool SteppedPtrMode = false;
  PHINode *Counter = nullptr;
  Value *CounterBack = nullptr;
  Value *Bound = nullptr;
  bool CountsDown = false;
  bool SignedBound = false;
  bool ReadsDst = false;
  NestedPageSliceLoop::GuestStream Dst;
  NestedPageSliceLoop::GuestStream Src;
  SmallPtrSet<LoadInst *, 8> DstLoads;
  SmallPtrSet<LoadInst *, 8> SrcLoads;
  SmallPtrSet<StoreInst *, 8> DstStores;
};

static bool isCondHoistableTripExpr(Value *V, Loop &L,
                                    SmallPtrSetImpl<Instruction *> &Visited) {
  if (L.isLoopInvariant(V)) return true;
  auto *I = dyn_cast<Instruction>(V);
  if (!I || !L.contains(I) || !I->getType()->isIntegerTy()) return false;
  if (Visited.contains(I)) return true;
  if (auto *Load = dyn_cast<LoadInst>(I)) {
    if (pointerAS(Load->getPointerOperand()) != 0 || Load->isAtomic() ||
        Load->isVolatile() || !Load->getType()->isIntegerTy() ||
        !L.isLoopInvariant(Load->getPointerOperand()))
      return false;
  } else if (!isa<BinaryOperator>(I) && !isa<CastInst>(I) &&
             !isa<CmpInst>(I) && !isa<SelectInst>(I)) {
    return false;
  }
  Visited.insert(I);
  for (Value *Op : I->operands()) {
    if (isa<LoadInst>(I)) break;
    if (!isCondHoistableTripExpr(Op, L, Visited)) return false;
  }
  return true;
}

static bool isCounterIndexValue(Value *V, PHINode *Counter) {
  if (V == Counter) return true;
  if (auto *Z = dyn_cast<ZExtInst>(V)) return Z->getOperand(0) == Counter;
  if (auto *S = dyn_cast<SExtInst>(V)) return S->getOperand(0) == Counter;
  return false;
}

static bool isCondCounterIndexedGuestGEP(GetElementPtrInst *GEP, Loop &L,
                                         PHINode *Counter) {
  return GEP && GEP->getPointerAddressSpace() == 1 &&
         GEP->getNumIndices() == 1 &&
         guestAccessBytes(GEP->getSourceElementType()) != 0 &&
         isCounterIndexValue(GEP->getOperand(1), Counter) &&
         pointerAS(GEP->getPointerOperand()) == 1 &&
         L.isLoopInvariant(GEP->getPointerOperand());
}

static bool extractCondElementStep(GetElementPtrInst *GEP, const DataLayout &DL,
                                   unsigned &ElemBytes, Value *&StepExpr,
                                   bool &IsConstOne) {
  ElemBytes = 0;
  StepExpr = nullptr;
  IsConstOne = false;
  if (!GEP || GEP->getPointerAddressSpace() != 1 || GEP->getNumIndices() != 1)
    return false;
  unsigned SrcBytes = guestAccessBytes(GEP->getSourceElementType());
  if (!SrcBytes) return false;
  Value *Idx = GEP->getOperand(1);
  if (auto *CI = dyn_cast<ConstantInt>(Idx)) {
    if (hasConstantByteOffset(GEP, DL, SrcBytes)) {
      ElemBytes = SrcBytes;
      IsConstOne = true;
      return true;
    }
    if (SrcBytes == 1 && CI->getValue().getActiveBits() <= 64) {
      uint64_t B = CI->getZExtValue();
      if (B == 2 || B == 4 || B == 8) {
        ElemBytes = static_cast<unsigned>(B);
        IsConstOne = true;
        return true;
      }
    }
    return false;
  }
  if (SrcBytes > 1) {
    ElemBytes = SrcBytes;
    StepExpr = Idx;
    return true;
  }
  if (auto *BO = dyn_cast<BinaryOperator>(Idx)) {
    if (BO->getOpcode() == Instruction::Shl) {
      if (auto *Amt = dyn_cast<ConstantInt>(BO->getOperand(1))) {
        if (Amt->getValue().getActiveBits() <= 32) {
          unsigned S = static_cast<unsigned>(Amt->getZExtValue());
          if (S == 1 || S == 2 || S == 3) {
            ElemBytes = 1u << S;
            StepExpr = BO->getOperand(0);
            return true;
          }
        }
      }
    } else if (BO->getOpcode() == Instruction::Mul) {
      for (unsigned I = 0; I != 2; ++I) {
        if (auto *C = dyn_cast<ConstantInt>(BO->getOperand(I))) {
          if (C->getValue().getActiveBits() <= 64) {
            uint64_t M = C->getZExtValue();
            if (M == 2 || M == 4 || M == 8) {
              ElemBytes = static_cast<unsigned>(M);
              StepExpr = BO->getOperand(1 - I);
              return true;
            }
          }
        }
      }
    }
  }
  ElemBytes = 1;
  StepExpr = Idx;
  return true;
}

static bool matchCondPtrPhiStep(PHINode *Phi, Value *Back, Loop &L,
                                const DataLayout &DL,
                                const SmallPtrSetImpl<BasicBlock *> &InLoop,
                                CondPtrStepInfo &Info) {
  Info = CondPtrStepInfo{};
  Info.Phi = Phi;
  SmallVector<Value *, 8> Work;
  SmallPtrSet<Value *, 16> Visited;
  Work.push_back(Back);
  while (!Work.empty()) {
    Value *V = Work.pop_back_val();
    if (V == Phi) {
      Info.HasRuntimeOrCondStep = true;
      continue;
    }
    if (!Visited.insert(V).second) continue;
    if (auto *GEP = dyn_cast<GetElementPtrInst>(V)) {
      if (GEP->getPointerOperand() != Phi || !InLoop.contains(GEP->getParent()))
        return false;
      unsigned EB = 0;
      Value *StepExpr = nullptr;
      bool IsConstOne = false;
      if (!extractCondElementStep(GEP, DL, EB, StepExpr, IsConstOne))
        return false;
      if (Info.ElementBytes == 0) Info.ElementBytes = EB;
      else if (Info.ElementBytes != EB) return false;
      if (!IsConstOne) {
        SmallPtrSet<Instruction *, 8> ExprVisited;
        if (!StepExpr || !StepExpr->getType()->isIntegerTy() ||
            !isCondHoistableTripExpr(StepExpr, L, ExprVisited))
          return false;
        Info.HasRuntimeOrCondStep = true;
        if (llvm::find(Info.RuntimeSteps, StepExpr) == Info.RuntimeSteps.end())
          Info.RuntimeSteps.push_back(StepExpr);
      }
      Info.StepGEPs.insert(GEP);
      continue;
    }
    if (auto *Sel = dyn_cast<SelectInst>(V)) {
      if (!InLoop.contains(Sel->getParent())) return false;
      Info.HasRuntimeOrCondStep = true;
      Info.ChainInsts.insert(Sel);
      Work.push_back(Sel->getTrueValue());
      Work.push_back(Sel->getFalseValue());
      continue;
    }
    if (auto *InternalPhi = dyn_cast<PHINode>(V)) {
      if (InternalPhi->getParent() == L.getHeader() ||
          !InLoop.contains(InternalPhi->getParent()))
        return false;
      for (unsigned K = 0; K != InternalPhi->getNumIncomingValues(); ++K) {
        if (!InLoop.contains(InternalPhi->getIncomingBlock(K))) return false;
        Work.push_back(InternalPhi->getIncomingValue(K));
      }
      Info.HasRuntimeOrCondStep = true;
      Info.ChainInsts.insert(InternalPhi);
      continue;
    }
    return false;
  }
  if (Info.StepGEPs.empty() || !Info.ElementBytes) return false;
  if (Back != *Info.StepGEPs.begin() || Info.StepGEPs.size() != 1 ||
      !Info.ChainInsts.empty())
    Info.HasRuntimeOrCondStep = true;
  auto IsValidUser = [&](User *U) -> bool {
    if (U == Phi) return true;
    auto *UI = dyn_cast<Instruction>(U);
    return UI && Info.ChainInsts.contains(UI);
  };
  for (GetElementPtrInst *G : Info.StepGEPs)
    for (User *U : G->users())
      if (!IsValidUser(U)) return false;
  for (Instruction *CI : Info.ChainInsts)
    for (User *U : CI->users())
      if (!IsValidUser(U)) return false;
  return true;
}

static NestedPageSliceLoop::GuestStream condGuestStreamForAccess(
    Value *Pointer, Type *AccessType, Loop &L, const DataLayout &DL,
    PHINode *Counter,
    const DenseMap<PHINode *, const CondPtrStepInfo *> &PtrStepMap) {
  using GuestStream = NestedPageSliceLoop::GuestStream;
  unsigned AccessBytes = guestAccessBytes(AccessType);
  if (!AccessBytes) return {};
  if (auto *Phi = dyn_cast<PHINode>(Pointer)) {
    if (auto It = PtrStepMap.find(Phi);
        It != PtrStepMap.end() && It->second->ElementBytes == AccessBytes)
      return GuestStream{Phi, nullptr, false, AccessType, AccessBytes};
    return {};
  }
  auto *GEP = dyn_cast<GetElementPtrInst>(Pointer);
  if (!GEP) return {};
  if (GEP->getNumIndices() == 1 && hasConstantByteOffset(GEP, DL, 0)) {
    if (auto *Phi = dyn_cast<PHINode>(GEP->getPointerOperand())) {
      if (auto It = PtrStepMap.find(Phi);
          It != PtrStepMap.end() && It->second->ElementBytes == AccessBytes)
        return GuestStream{Phi, nullptr, false, AccessType, AccessBytes};
    }
    return {};
  }
  if (isCondCounterIndexedGuestGEP(GEP, L, Counter) &&
      guestAccessBytes(GEP->getSourceElementType()) == AccessBytes)
    return GuestStream{nullptr, GEP->getPointerOperand(), true, AccessType,
                       AccessBytes};
  return {};
}

// Match an innermost multi-block, single-header, single-latch, acyclic-body
// loop (e.g. verbatim Wine 11.0 draw_glyph_8888, draw_subpixel_glyph_8888,
// blend_rects_32) so GuestVA row spans hoist outside conditional pixel loops
// with zero changes to pixel math.
bool matchConditionalNestedPageSliceLoop(Loop &L, const DataLayout &DL,
                                         ConditionalPageSliceLoop &Out,
                                         std::string &Reason) {
  Out = ConditionalPageSliceLoop{};
  if (!L.isInnermost()) {
    Reason = "cond_loop_not_innermost";
    return false;
  }
  const unsigned NumBlocks = L.getBlocks().size();
  if (NumBlocks < 2 || NumBlocks > 32) {
    Reason = "cond_loop_block_count_out_of_range";
    return false;
  }
  BasicBlock *Header = L.getHeader();
  BasicBlock *Preheader = L.getLoopPreheader();
  BasicBlock *Latch = L.getLoopLatch();
  BasicBlock *Exit = L.getExitBlock();
  if (!Header || !Preheader || !Latch || !Exit || Latch == Header) {
    Reason = "cond_missing_dedicated_preheader_latch_or_exit";
    return false;
  }
  if (!Exit->phis().empty()) {
    Reason = "cond_exit_has_lcssa_phis";
    return false;
  }
  auto *PreBranch = dyn_cast<BranchInst>(Preheader->getTerminator());
  if (!PreBranch || !PreBranch->isUnconditional() ||
      PreBranch->getSuccessor(0) != Header) {
    Reason = "cond_preheader_not_single_entry";
    return false;
  }
  auto *LatchBr = dyn_cast<BranchInst>(Latch->getTerminator());
  if (!LatchBr || !LatchBr->isConditional()) {
    Reason = "cond_latch_not_conditional_branch";
    return false;
  }
  BasicBlock *Outside = nullptr;
  bool ExitOnTrue = false;
  for (unsigned I = 0; I != 2; ++I) {
    BasicBlock *Succ = LatchBr->getSuccessor(I);
    if (Succ == Header) continue;
    if (L.contains(Succ) || Outside) {
      Reason = "cond_latch_edge_not_unique_exit";
      return false;
    }
    Outside = Succ;
    ExitOnTrue = I == 0;
  }
  if (!Outside || Outside != Exit) {
    Reason = "cond_exit_not_unique";
    return false;
  }
  auto *Cmp = dyn_cast<ICmpInst>(LatchBr->getCondition());
  if (!Cmp) {
    Reason = "cond_latch_not_icmp";
    return false;
  }

  unsigned HeaderPreds = 0;
  bool HasPre = false, HasLatch = false;
  for (BasicBlock *Pred : predecessors(Header)) {
    ++HeaderPreds;
    HasPre |= (Pred == Preheader);
    HasLatch |= (Pred == Latch);
  }
  if (HeaderPreds != 2 || !HasPre || !HasLatch) {
    Reason = "cond_header_preds_not_canonical";
    return false;
  }

  // Verify unique exit edge and acyclic body via Kahn topological sort
  // (ignoring only the single backedge Latch -> Header).
  SmallPtrSet<BasicBlock *, 32> InLoop;
  for (BasicBlock *BB : L.getBlocks()) InLoop.insert(BB);
  DenseMap<BasicBlock *, unsigned> InDegree;
  for (BasicBlock *BB : L.getBlocks()) InDegree[BB] = 0;
  for (BasicBlock *BB : L.getBlocks()) {
    for (BasicBlock *Succ : successors(BB)) {
      if (BB == Latch && Succ == Header) continue;
      if (BB == Latch && Succ == Exit) continue;
      if (!InLoop.contains(Succ)) {
        Reason = "cond_internal_block_exits_loop";
        return false;
      }
      if (Succ == Header) {
        Reason = "cond_non_latch_backedge";
        return false;
      }
      InDegree[Succ] = InDegree[Succ] + 1;
    }
  }
  SmallVector<BasicBlock *, 32> Queue;
  Queue.push_back(Header);
  while (!Queue.empty()) {
    BasicBlock *Cur = Queue.pop_back_val();
    Out.BodyBlocks.push_back(Cur);
    if (Cur == Latch) continue;
    for (BasicBlock *Succ : successors(Cur)) {
      if (!InLoop.contains(Succ)) continue;
      unsigned &Deg = InDegree[Succ];
      if (Deg == 0) {
        Reason = "cond_body_not_acyclic";
        return false;
      }
      if (--Deg == 0) Queue.push_back(Succ);
    }
  }
  if (Out.BodyBlocks.size() != NumBlocks ||
      Out.BodyBlocks.front() != Header ||
      Out.BodyBlocks.back() != Latch) {
    Reason = "cond_body_not_topological_header_to_latch";
    return false;
  }

  // Validate Header PHIs: exactly one unit-stride integer counter; any other
  // integer PHI becomes a pass-through ScalarStatePhi (e.g. Bresenham err /
  // new_pix); any AS1 pointer PHI must be a monotonic {0, +inc} cursor chain.
  SmallPtrSet<GetElementPtrInst *, 8> PointerSteps;
  SmallPtrSet<Instruction *, 16> AllChainInsts;
  for (PHINode &Phi : Header->phis()) {
    int PreIndex = Phi.getBasicBlockIndex(Preheader);
    int BackIndex = Phi.getBasicBlockIndex(Latch);
    if (PreIndex < 0 || BackIndex < 0 || Phi.getNumIncomingValues() != 2) {
      Reason = "cond_header_phi_noncanonical";
      return false;
    }
    Value *Initial = Phi.getIncomingValue(PreIndex);
    Value *Back = Phi.getIncomingValue(BackIndex);
    if (!L.isLoopInvariant(Initial)) {
      Reason = "cond_header_phi_init_not_invariant";
      return false;
    }
    if (Phi.getType()->isPointerTy()) {
      CondPtrStepInfo StepInfo;
      if (pointerAS(&Phi) != 1 || pointerAS(Initial) != 1 ||
          !matchCondPtrPhiStep(&Phi, Back, L, DL, InLoop, StepInfo)) {
        Reason = "cond_header_ptr_phi_unsupported";
        return false;
      }
      if (StepInfo.HasRuntimeOrCondStep) Out.SteppedPtrMode = true;
      for (GetElementPtrInst *G : StepInfo.StepGEPs) PointerSteps.insert(G);
      for (Instruction *CI : StepInfo.ChainInsts) AllChainInsts.insert(CI);
      Out.PtrSteps.push_back(std::move(StepInfo));
    } else if (Phi.getType()->isIntegerTy(1) || Phi.getType()->isIntegerTy(8) ||
               Phi.getType()->isIntegerTy(16) || Phi.getType()->isIntegerTy(32) ||
               Phi.getType()->isIntegerTy(64)) {
      bool MatchedCounter = false;
      auto *Update = dyn_cast<BinaryOperator>(Back);
      if (Update && (Phi.getType()->isIntegerTy(32) || Phi.getType()->isIntegerTy(64))) {
        if (auto *Zero = dyn_cast<ConstantInt>(Initial);
            Zero && Zero->isZero() && Update->getOpcode() == Instruction::Add &&
            (Update->getOperand(0) == &Phi || Update->getOperand(1) == &Phi)) {
          Value *Step = Update->getOperand(Update->getOperand(0) == &Phi ? 1 : 0);
          auto *One = dyn_cast<ConstantInt>(Step);
          bool HasCmp = Cmp->getOperand(0) == Update || Cmp->getOperand(1) == Update;
          Value *Bound = HasCmp ? Cmp->getOperand(Cmp->getOperand(0) == Update ? 1 : 0) : nullptr;
          SmallPtrSet<Instruction *, 8> Visited;
          bool BoundOk = Bound && isCondHoistableTripExpr(Bound, L, Visited) &&
                         Bound->getType() == Phi.getType();
          bool SignedLess = (Cmp->getPredicate() == ICmpInst::ICMP_SLT && !ExitOnTrue &&
                             Cmp->getOperand(0) == Update) ||
                            (Cmp->getPredicate() == ICmpInst::ICMP_SGE && ExitOnTrue &&
                             Cmp->getOperand(0) == Update) ||
                            (Cmp->getPredicate() == ICmpInst::ICMP_SGT && !ExitOnTrue &&
                             Cmp->getOperand(1) == Update) ||
                            (Cmp->getPredicate() == ICmpInst::ICMP_SLE && ExitOnTrue &&
                             Cmp->getOperand(1) == Update);
          bool UnsignedLess = (Cmp->getPredicate() == ICmpInst::ICMP_ULT && !ExitOnTrue &&
                               Cmp->getOperand(0) == Update) ||
                              (Cmp->getPredicate() == ICmpInst::ICMP_UGE && ExitOnTrue &&
                               Cmp->getOperand(0) == Update) ||
                              (Cmp->getPredicate() == ICmpInst::ICMP_UGT && !ExitOnTrue &&
                               Cmp->getOperand(1) == Update) ||
                              (Cmp->getPredicate() == ICmpInst::ICMP_ULE && ExitOnTrue &&
                               Cmp->getOperand(1) == Update);
          if (One && One->isOne() && HasCmp && BoundOk &&
              (loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_EQ) ||
               loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE) ||
               UnsignedLess || SignedLess)) {
            if (Out.Counter) {
              Reason = "cond_multiple_counters";
              return false;
            }
            Out.Counter = &Phi;
            Out.CounterBack = Back;
            Out.Bound = Bound;
            Out.CountsDown = false;
            Out.SignedBound = SignedLess;
            MatchedCounter = true;
          }
        }
        if (!MatchedCounter) {
          bool IsDec = false;
          if (Update->getOpcode() == Instruction::Sub && Update->getOperand(0) == &Phi) {
            auto *One = dyn_cast<ConstantInt>(Update->getOperand(1));
            IsDec = One && One->isOne();
          } else if (Update->getOpcode() == Instruction::Add &&
                     (Update->getOperand(0) == &Phi || Update->getOperand(1) == &Phi)) {
            auto *M1 = dyn_cast<ConstantInt>(Update->getOperand(Update->getOperand(0) == &Phi ? 1 : 0));
            IsDec = M1 && M1->isMinusOne();
          }
          bool HasCmpUpd = Cmp->getOperand(0) == Update || Cmp->getOperand(1) == Update;
          Value *OtherUpd = HasCmpUpd ? Cmp->getOperand(Cmp->getOperand(0) == Update ? 1 : 0) : nullptr;
          auto *Zero = dyn_cast_or_null<ConstantInt>(OtherUpd);
          bool HasCmpPhi = Cmp->getOperand(0) == &Phi || Cmp->getOperand(1) == &Phi;
          Value *OtherPhi = HasCmpPhi ? Cmp->getOperand(Cmp->getOperand(0) == &Phi ? 1 : 0) : nullptr;
          auto *One = dyn_cast_or_null<ConstantInt>(OtherPhi);
          bool CmpExit = loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_EQ) ||
                         loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE);
          if (IsDec && CmpExit &&
              ((HasCmpUpd && Zero && Zero->isZero()) ||
               (HasCmpPhi && One && One->isOne()))) {
            if (Out.Counter) {
              Reason = "cond_multiple_counters";
              return false;
            }
            Out.Counter = &Phi;
            Out.CounterBack = Back;
            Out.Bound = Initial;
            Out.CountsDown = true;
            Out.SignedBound = false;
            MatchedCounter = true;
          }
        }
      }
      if (!MatchedCounter) {
        Out.ScalarStatePhis.push_back(&Phi);
      }
    } else {
      Reason = "cond_header_phi_type_unsupported";
      return false;
    }
    Out.Phis.push_back(&Phi);
  }
  if (!Out.Counter) {
    Reason = "cond_no_unit_stride_counter";
    return false;
  }

  DenseMap<PHINode *, const CondPtrStepInfo *> PtrStepMap;
  for (const CondPtrStepInfo &Info : Out.PtrSteps)
    PtrStepMap[Info.Phi] = &Info;

  // Validate all instructions in all body blocks and collect AS1 accesses.
  SmallVector<LoadInst *, 16> GuestLoads;
  SmallVector<StoreInst *, 8> GuestStores;
  for (BasicBlock *BB : Out.BodyBlocks) {
    for (Instruction &I : *BB) {
      if (isa<DbgInfoIntrinsic>(&I)) continue;
      if (auto *Phi = dyn_cast<PHINode>(&I)) {
        if (BB != Header) {
          for (unsigned K = 0; K != Phi->getNumIncomingValues(); ++K) {
            if (!InLoop.contains(Phi->getIncomingBlock(K))) {
              Reason = "cond_internal_phi_external_incoming";
              return false;
            }
          }
        }
        continue;
      }
      if (&I == BB->getTerminator()) {
        if (!isa<BranchInst>(&I) && !isa<SwitchInst>(&I)) {
          Reason = "cond_unsupported_terminator";
          return false;
        }
        continue;
      }
      if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
        if (GEP->getPointerAddressSpace() == 1 &&
            !PointerSteps.contains(GEP) &&
            !hasConstantByteOffset(GEP, DL, 0) &&
            !isCondCounterIndexedGuestGEP(GEP, L, Out.Counter)) {
          Reason = "cond_non_unit_guest_gep";
          return false;
        }
        continue;
      }
      if (auto *Load = dyn_cast<LoadInst>(&I)) {
        if (Load->isAtomic() || Load->isVolatile()) {
          Reason = "cond_atomic_or_volatile_load";
          return false;
        }
        if (pointerAS(Load->getPointerOperand()) == 1) {
          if (!guestAccessBytes(Load->getType())) {
            Reason = "cond_unsupported_guest_load_type";
            return false;
          }
          GuestLoads.push_back(Load);
        } else if (pointerAS(Load->getPointerOperand()) != 0 ||
                   Load->getType()->isPointerTy()) {
          // Dependent AS0 loads (e.g. ranges[cov], gamma_ramp->decode[d]) are
          // safe private mem1 reads; only reject pointer-typed or non-AS0 loads.
          Reason = "cond_unsupported_private_load";
          return false;
        }
        continue;
      }
      if (auto *Store = dyn_cast<StoreInst>(&I)) {
        if (pointerAS(Store->getPointerOperand()) != 1 || Store->isAtomic() ||
            Store->isVolatile() ||
            !guestAccessBytes(Store->getValueOperand()->getType())) {
          Reason = "cond_unsupported_store";
          return false;
        }
        GuestStores.push_back(Store);
        continue;
      }
      if (!isa<BinaryOperator>(&I) && !isa<CastInst>(&I) &&
          !isa<CmpInst>(&I) && !isa<SelectInst>(&I) && !isa<FreezeInst>(&I)) {
        Reason = "cond_unsupported_instruction";
        return false;
      }
      // Reject any value escaping the loop body.
      for (User *U : I.users()) {
        auto *UI = dyn_cast<Instruction>(U);
        if (UI && !InLoop.contains(UI->getParent())) {
          Reason = "cond_value_escapes_loop";
          return false;
        }
      }
    }
  }
  if (GuestStores.empty()) {
    Reason = "cond_no_guest_stores";
    return false;
  }
  for (StoreInst *St : GuestStores) {
    auto S = condGuestStreamForAccess(St->getPointerOperand(),
                                      St->getValueOperand()->getType(), L, DL,
                                      Out.Counter, PtrStepMap);
    if (!S.valid()) {
      Reason = "cond_store_not_unit_stride_stream";
      return false;
    }
    if (!Out.Dst.valid()) Out.Dst = S;
    else if (!sameGuestStream(Out.Dst, S)) {
      Reason = "cond_multiple_dst_streams";
      return false;
    }
    Out.DstStores.insert(St);
  }
  for (LoadInst *Ld : GuestLoads) {
    auto S = condGuestStreamForAccess(Ld->getPointerOperand(), Ld->getType(),
                                      L, DL, Out.Counter, PtrStepMap);
    if (!S.valid()) {
      Reason = "cond_load_not_unit_stride_stream";
      return false;
    }
    if (sameGuestStream(S, Out.Dst)) {
      Out.ReadsDst = true;
      Out.DstLoads.insert(Ld);
    } else {
      if (Out.Src.valid() && !sameGuestStream(Out.Src, S)) {
        Reason = "cond_more_than_two_guest_streams";
        return false;
      }
      Out.Src = S;
      Out.SrcLoads.insert(Ld);
    }
  }
  for (const CondPtrStepInfo &Info : Out.PtrSteps) {
    if (Info.Phi != Out.Dst.Phi && Info.Phi != Out.Src.Phi) {
      Reason = "cond_unused_ptr_phi";
      return false;
    }
    if (Out.SteppedPtrMode) {
      for (User *U : Info.Phi->users()) {
        auto *UI = dyn_cast<Instruction>(U);
        if (!UI || !InLoop.contains(UI->getParent())) continue;
        if (auto *L = dyn_cast<LoadInst>(UI)) {
          if (Out.DstLoads.contains(L) || Out.SrcLoads.contains(L)) continue;
        } else if (auto *S = dyn_cast<StoreInst>(UI)) {
          if (Out.DstStores.contains(S)) continue;
        } else if (auto *G = dyn_cast<GetElementPtrInst>(UI)) {
          if (Info.StepGEPs.contains(G)) continue;
          if (hasConstantByteOffset(G, DL, 0)) {
            bool OnlyMem = true;
            for (User *GU : G->users()) {
              if (auto *GL = dyn_cast<LoadInst>(GU)) {
                if (Out.DstLoads.contains(GL) || Out.SrcLoads.contains(GL)) continue;
              } else if (auto *GS = dyn_cast<StoreInst>(GU)) {
                if (Out.DstStores.contains(GS)) continue;
              }
              OnlyMem = false;
              break;
            }
            if (OnlyMem) continue;
          }
        } else if (Info.ChainInsts.contains(UI)) {
          continue;
        }
        Reason = "cond_stepped_ptr_phi_extra_use";
        return false;
      }
    }
  }
  Out.L = &L;
  Out.Header = Header;
  Out.Preheader = Preheader;
  Out.Latch = Latch;
  Out.Exit = Exit;
  return true;
}

void buildConditionalNestedPageSliceLoop(Function &F,
                                         const ConditionalPageSliceLoop &Shape) {
  Module &M = *F.getParent();
  LLVMContext &C = M.getContext();
  Type *I32 = Type::getInt32Ty(C);
  Type *I64 = Type::getInt64Ty(C);
  FunctionType *WriteSliceTy = FunctionType::get(I32, {I64, I32, I32}, false);
  FunctionType *RwSliceTy = FunctionType::get(I32, {I64, I64, I32, I32}, false);
  const bool MixedWidth = Shape.Src.valid() &&
      Shape.Dst.ElementBytes != Shape.Src.ElementBytes;
  FunctionCallee ReadSlice = (Shape.Src.valid() || Shape.ReadsDst)
      ? addWasmImport(M, "__kwfex_auto_page_slice_read_span", "kwfex_guestva_raw",
                      "page_slice_read_span", WriteSliceTy)
      : FunctionCallee();
  FunctionCallee WriteSlice = MixedWidth
      ? addWasmImport(M, "__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw",
                      "page_slice_write_span", WriteSliceTy)
      : FunctionCallee();
  FunctionCallee Slice = !Shape.Src.valid()
      ? addWasmImport(M, "__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw",
                      "page_slice_write_span", WriteSliceTy)
      : addWasmImport(M, "__kwfex_auto_page_slice_rw_span", "kwfex_guestva_raw",
                      "page_slice_rw_span", RwSliceTy);

  BasicBlock *Header = Shape.Header;
  BasicBlock *Preheader = Shape.Preheader;
  BasicBlock *Latch = Shape.Latch;
  BasicBlock *Exit = Shape.Exit;
  SmallVector<Value *, 4> AllRuntimeSteps;
  SmallPtrSet<PHINode *, 4> PtrPhiSet;
  SmallPtrSet<PHINode *, 4> ScalarStateSet;
  SmallPtrSet<GetElementPtrInst *, 8> AllStepGEPs;
  SmallPtrSet<Instruction *, 16> AllChainInsts;
  for (PHINode *SP : Shape.ScalarStatePhis) ScalarStateSet.insert(SP);
  for (const CondPtrStepInfo &Info : Shape.PtrSteps) {
    PtrPhiSet.insert(Info.Phi);
    for (GetElementPtrInst *G : Info.StepGEPs) AllStepGEPs.insert(G);
    for (Instruction *CI : Info.ChainInsts) AllChainInsts.insert(CI);
    for (Value *S : Info.RuntimeSteps) {
      if (llvm::find(AllRuntimeSteps, S) == AllRuntimeSteps.end())
        AllRuntimeSteps.push_back(S);
    }
  }
  const bool SteppedPtrMode = Shape.SteppedPtrMode;

  BasicBlock *Check = BasicBlock::Create(C, "cond.slice.check", &F, Header);
  BasicBlock *Ready = BasicBlock::Create(C, "cond.slice.ready", &F, Header);
  BasicBlock *StepCheck = !AllRuntimeSteps.empty()
      ? BasicBlock::Create(C, "cond.slice.step.check", &F, Header)
      : nullptr;
  BasicBlock *SliceRequest = BasicBlock::Create(C, "cond.slice.request", &F, Header);
  BasicBlock *ReadSliceCheck = (Shape.ReadsDst || MixedWidth)
      ? BasicBlock::Create(C, "cond.slice.read.check", &F, Header)
      : nullptr;
  BasicBlock *FastInit = BasicBlock::Create(C, "cond.slice.fast.init", &F, Header);
  BasicBlock *FastLoopPreheader = BasicBlock::Create(C, "cond.slice.fast.pre", &F, Header);
  BasicBlock *FastHeader = BasicBlock::Create(C, "cond.slice.fast.hdr", &F, Header);
  BasicBlock *FastDone = BasicBlock::Create(C, "cond.slice.fast.done", &F, Header);

  IRBuilder<> EntryBuilder(&*F.getEntryBlock().getFirstInsertionPt());
  ArrayType *OffsetArray = ArrayType::get(I64, 5);
  AllocaInst *Offsets = EntryBuilder.CreateAlloca(OffsetArray, nullptr,
                                                   "cond.slice.offsets");
  Value *OutOffsetPtr = EntryBuilder.CreatePtrToInt(Offsets, I32, "cond.slice.off.ptr32");

  // Rewire Preheader -> Check (only on the Preheader -> Header edge).
  cast<BranchInst>(Preheader->getTerminator())->setSuccessor(0, Check);

  DenseMap<PHINode *, PHINode *> StatePhis;
  IRBuilder<> CheckBuilder(Check);
  for (PHINode *Phi : Shape.Phis) {
    PHINode *State = CheckBuilder.CreatePHI(Phi->getType(), 2,
                                             Phi->getName() + ".cond.state");
    StatePhis[Phi] = State;
    State->addIncoming(Phi->getIncomingValue(Phi->getBasicBlockIndex(Preheader)),
                       Preheader);
  }
  PHINode *CounterState = StatePhis.lookup(Shape.Counter);
  DenseMap<Value *, Value *> TripClones;
  Value *TripBound = cloneTripExpression(Shape.Bound, *Shape.L, CheckBuilder, TripClones);
  Value *Remaining = Shape.CountsDown
      ? static_cast<Value *>(CounterState)
      : CheckBuilder.CreateSub(TripBound, CounterState, "cond.slice.rem");
  Value *HasRemaining = Shape.CountsDown
      ? CheckBuilder.CreateICmpNE(CounterState, ConstantInt::get(CounterState->getType(), 0),
                                  "cond.slice.has.rem")
      : CheckBuilder.CreateICmpULT(CounterState, TripBound, "cond.slice.has.rem");
  Value *NonzeroTripSeed = Shape.SignedBound
      ? CheckBuilder.CreateICmpSGT(TripBound, ConstantInt::get(TripBound->getType(), 0),
                                   "cond.slice.pos.bound")
      : CheckBuilder.CreateICmpNE(TripBound, ConstantInt::get(TripBound->getType(), 0),
                                  "cond.slice.nz.bound");

  auto *CounterTy = cast<IntegerType>(CounterState->getType());
  const unsigned MaxElementBytes = Shape.Src.valid() &&
      Shape.Src.ElementBytes > Shape.Dst.ElementBytes
          ? Shape.Src.ElementBytes : Shape.Dst.ElementBytes;
  const unsigned MaxChunkElems = 65536u / MaxElementBytes;
  Value *Cap = ConstantInt::get(CounterTy, MaxChunkElems);
  Value *CappedElems = CheckBuilder.CreateSelect(
      CheckBuilder.CreateICmpUGT(Remaining, Cap), Cap, Remaining, "cond.slice.cap");
  Value *CappedI32 = CounterTy->getBitWidth() == 32
      ? CappedElems : CheckBuilder.CreateTrunc(CappedElems, I32, "cond.slice.cap.i32");
  Value *RowMaxBytes = CheckBuilder.CreateMul(
      CappedI32, ConstantInt::get(I32, MaxElementBytes), "cond.slice.row.max.bytes");
  Value *DstRequestBytes = CheckBuilder.CreateMul(
      CappedI32, ConstantInt::get(I32, Shape.Dst.ElementBytes), "cond.slice.dst.req");
  Value *SrcRequestBytes = Shape.Src.valid()
      ? CheckBuilder.CreateMul(
            CappedI32, ConstantInt::get(I32, Shape.Src.ElementBytes), "cond.slice.src.req")
      : nullptr;

  Value *DstPointer = guestStreamPointerAtState(Shape.Dst, StatePhis,
                                                 Shape.Counter, CheckBuilder);
  Value *DstVA = CheckBuilder.CreatePtrToInt(DstPointer, I64, "cond.slice.dst.va");
  cast<Instruction>(DstVA)->setMetadata(
      "kwfex.guestva.page_slice", MDNode::get(C, ArrayRef<Metadata *>()));
  Value *SrcVA = nullptr;
  if (Shape.Src.valid()) {
    Value *SrcPointer = guestStreamPointerAtState(Shape.Src, StatePhis,
                                                   Shape.Counter, CheckBuilder);
    SrcVA = CheckBuilder.CreatePtrToInt(SrcPointer, I64, "cond.slice.src.va");
    cast<Instruction>(SrcVA)->setMetadata(
        "kwfex.guestva.page_slice", MDNode::get(C, ArrayRef<Metadata *>()));
  }
  CheckBuilder.CreateCondBr(NonzeroTripSeed, Ready, Header);

  IRBuilder<> ReadyBuilder(Ready);
  ReadyBuilder.CreateCondBr(HasRemaining, StepCheck ? StepCheck : SliceRequest, Exit);

  if (StepCheck) {
    IRBuilder<> SCB(StepCheck);
    DenseMap<Value *, Value *> StepClones;
    Value *AllStepsOne = ConstantInt::getTrue(C);
    for (Value *StepVal : AllRuntimeSteps) {
      Value *Cloned = cloneTripExpression(StepVal, *Shape.L, SCB, StepClones);
      Value *IsOne = SCB.CreateICmpEQ(
          Cloned, ConstantInt::get(Cloned->getType(), 1), "cond.slice.step.eq1");
      AllStepsOne = SCB.CreateAnd(AllStepsOne, IsOne, "cond.slice.all.steps1");
    }
    SCB.CreateCondBr(AllStepsOne, SliceRequest, Header);
  }

  IRBuilder<> SliceBuilder(SliceRequest);
  const unsigned InitOffs = MixedWidth ? 5u : (Shape.ReadsDst ? 3u : 2u);
  for (unsigned Idx = 0; Idx < InitOffs; ++Idx) {
    Value *OP = SliceBuilder.CreateInBoundsGEP(
        OffsetArray, Offsets, {ConstantInt::get(I32, 0), ConstantInt::get(I32, Idx)},
        "cond.slice.off.init");
    SliceBuilder.CreateStore(ConstantInt::get(I64, 0), OP);
  }
  Value *SliceBytes = Shape.Src.valid()
      ? SliceBuilder.CreateCall(Slice, {DstVA, SrcVA, RowMaxBytes, OutOffsetPtr},
                                "cond.slice.rw.bytes")
      : SliceBuilder.CreateCall(Slice, {DstVA, RowMaxBytes, OutOffsetPtr},
                                "cond.slice.w.bytes");
  Value *BoundedBytes = SliceBuilder.CreateSelect(
      SliceBuilder.CreateICmpULE(SliceBytes, RowMaxBytes), SliceBytes,
      ConstantInt::get(I32, 0), "cond.slice.bounded");
  Value *FastSpanBytes = BoundedBytes;
  if (Shape.ReadsDst || MixedWidth) {
    SliceBuilder.CreateCondBr(
        SliceBuilder.CreateICmpUGT(BoundedBytes, ConstantInt::get(I32, 0)),
        ReadSliceCheck, Header);
    IRBuilder<> RB(ReadSliceCheck);
    auto OffPtr = [&](unsigned Index, const Twine &Name) -> Value * {
      return RB.CreateInBoundsGEP(
          OffsetArray, Offsets, {ConstantInt::get(I32, 0), ConstantInt::get(I32, Index)}, Name);
    };
    if (MixedWidth) {
      Value *DWOut = OffPtr(2, "cond.slice.dw.out");
      Value *SROut = OffPtr(3, "cond.slice.sr.out");
      Value *DWBytes = RB.CreateCall(
          WriteSlice, {DstVA, DstRequestBytes, RB.CreatePtrToInt(DWOut, I32)}, "cond.slice.dw.b");
      Value *SRBytes = RB.CreateCall(
          ReadSlice, {SrcVA, SrcRequestBytes, RB.CreatePtrToInt(SROut, I32)}, "cond.slice.sr.b");
      Value *DWB = RB.CreateSelect(RB.CreateICmpULE(DWBytes, DstRequestBytes), DWBytes, ConstantInt::get(I32, 0));
      Value *SRB = RB.CreateSelect(RB.CreateICmpULE(SRBytes, SrcRequestBytes), SRBytes, ConstantInt::get(I32, 0));
      Value *DWA = RB.CreateLoad(I64, OffPtr(0, "cond.slice.dwa.p"));
      Value *DWE = RB.CreateLoad(I64, DWOut);
      Value *SRA = RB.CreateLoad(I64, OffPtr(1, "cond.slice.sra.p"));
      Value *SRE = RB.CreateLoad(I64, SROut);
      Value *Agree = RB.CreateAnd(RB.CreateICmpEQ(DWA, DWE), RB.CreateICmpEQ(SRA, SRE));
      Value *DRB = nullptr;
      if (Shape.ReadsDst) {
        Value *DROut = OffPtr(4, "cond.slice.dr.out");
        Value *DRBytes = RB.CreateCall(
            ReadSlice, {DstVA, DstRequestBytes, RB.CreatePtrToInt(DROut, I32)}, "cond.slice.dr.b");
        DRB = RB.CreateSelect(RB.CreateICmpULE(DRBytes, DstRequestBytes), DRBytes, ConstantInt::get(I32, 0));
        Agree = RB.CreateAnd(Agree, RB.CreateICmpEQ(DWE, RB.CreateLoad(I64, DROut)));
      }
      Value *Elems = RB.CreateUDiv(BoundedBytes, ConstantInt::get(I32, MaxElementBytes));
      Value *DE = RB.CreateUDiv(DWB, ConstantInt::get(I32, Shape.Dst.ElementBytes));
      Value *SE = RB.CreateUDiv(SRB, ConstantInt::get(I32, Shape.Src.ElementBytes));
      Elems = RB.CreateSelect(RB.CreateICmpULT(Elems, DE), Elems, DE);
      Elems = RB.CreateSelect(RB.CreateICmpULT(Elems, SE), Elems, SE);
      if (DRB) {
        Value *DRE = RB.CreateUDiv(DRB, ConstantInt::get(I32, Shape.Dst.ElementBytes));
        Elems = RB.CreateSelect(RB.CreateICmpULT(Elems, DRE), Elems, DRE);
      }
      Value *Ok = RB.CreateAnd(Agree, RB.CreateICmpUGT(Elems, ConstantInt::get(I32, 0)));
      FastSpanBytes = RB.CreateMul(Elems, ConstantInt::get(I32, MaxElementBytes));
      RB.CreateCondBr(Ok, FastInit, Header);
    } else {
      Value *DROut = OffPtr(2, "cond.slice.dr.out");
      Value *DRBytes = RB.CreateCall(
          ReadSlice, {DstVA, RowMaxBytes, RB.CreatePtrToInt(DROut, I32)}, "cond.slice.dr.b");
      Value *DRB = RB.CreateSelect(RB.CreateICmpULE(DRBytes, RowMaxBytes), DRBytes, ConstantInt::get(I32, 0));
      Value *DWOff = RB.CreateLoad(I64, OffPtr(0, "cond.slice.dwo.p"));
      Value *DROff = RB.CreateLoad(I64, DROut);
      Value *Same = RB.CreateICmpEQ(DWOff, DROff);
      Value *MinB = RB.CreateSelect(RB.CreateICmpULT(DRB, BoundedBytes), DRB, BoundedBytes);
      FastSpanBytes = RB.CreateSelect(Same, MinB, ConstantInt::get(I32, 0));
      RB.CreateCondBr(RB.CreateICmpUGT(FastSpanBytes, ConstantInt::get(I32, 0)), FastInit, Header);
    }
  } else {
    SliceBuilder.CreateCondBr(
        SliceBuilder.CreateICmpUGT(BoundedBytes, ConstantInt::get(I32, 0)),
        FastInit, Header);
  }

  IRBuilder<> FastInitBuilder(FastInit);
  unsigned ElementShift = 0;
  while ((1u << ElementShift) < MaxElementBytes) ++ElementShift;
  Value *UsableBytes = FastInitBuilder.CreateSelect(
      FastInitBuilder.CreateICmpULT(FastSpanBytes, RowMaxBytes), FastSpanBytes, RowMaxBytes);
  Value *ChunkElems = FastInitBuilder.CreateLShr(UsableBytes, ConstantInt::get(I32, ElementShift),
                                                 "cond.slice.chunk.elems");
  Value *DstOffset = FastInitBuilder.CreateLoad(
      I64, FastInitBuilder.CreateInBoundsGEP(
               OffsetArray, Offsets, {ConstantInt::get(I32, 0), ConstantInt::get(I32, 0)}),
      "cond.slice.dst.off");
  PointerType *BackingPtrTy = PointerType::get(C, 2);
  auto *DstRoot = cast<Instruction>(FastInitBuilder.CreateIntToPtr(
      DstOffset, BackingPtrTy, "cond.slice.dst.root"));
  DstRoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, ArrayRef<Metadata *>()));
  Value *DstBackingBase = DstRoot;
  Value *SrcBackingBase = nullptr;
  if (Shape.Src.valid()) {
    Value *SrcOffset = FastInitBuilder.CreateLoad(
        I64, FastInitBuilder.CreateInBoundsGEP(
                 OffsetArray, Offsets, {ConstantInt::get(I32, 0), ConstantInt::get(I32, 1)}),
        "cond.slice.src.off");
    auto *SrcRoot = cast<Instruction>(FastInitBuilder.CreateIntToPtr(
        SrcOffset, BackingPtrTy, "cond.slice.src.root"));
    SrcRoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, ArrayRef<Metadata *>()));
    SrcBackingBase = SrcRoot;
  }
  FastInitBuilder.CreateCondBr(
      FastInitBuilder.CreateICmpUGT(ChunkElems, ConstantInt::get(I32, 0)),
      FastLoopPreheader, Header);

  IRBuilder<>(FastLoopPreheader).CreateBr(FastHeader);

  // Create cloned BasicBlocks for the entire acyclic body in topological order.
  DenseMap<BasicBlock *, BasicBlock *> BBMap;
  for (BasicBlock *BB : Shape.BodyBlocks) {
    BBMap[BB] = BasicBlock::Create(C, BB->getName() + ".condfast", &F, FastDone);
  }
  BasicBlock *FastBodyEntry = BBMap.lookup(Header);
  BasicBlock *FastLatch = BBMap.lookup(Latch);

  IRBuilder<> FH(FastHeader);
  PHINode *FastIndex = FH.CreatePHI(I32, 2, "cond.slice.idx");
  FastIndex->addIncoming(ConstantInt::get(I32, 0), FastLoopPreheader);
  DenseMap<PHINode *, PHINode *> FastPtrIdx;
  if (SteppedPtrMode) {
    for (const CondPtrStepInfo &Info : Shape.PtrSteps) {
      PHINode *FPtrIdx = FH.CreatePHI(I32, 2, Info.Phi->getName() + ".cond.pidx");
      FPtrIdx->addIncoming(ConstantInt::get(I32, 0), FastLoopPreheader);
      FastPtrIdx[Info.Phi] = FPtrIdx;
    }
  }
  DenseMap<PHINode *, PHINode *> FastPhis;
  DenseMap<Value *, Value *> ClonedValues;
  for (PHINode *Phi : Shape.Phis) {
    if (SteppedPtrMode && PtrPhiSet.contains(Phi)) continue;
    PHINode *FP = FH.CreatePHI(Phi->getType(), 2, Phi->getName() + ".condfast");
    FastPhis[Phi] = FP;
    FP->addIncoming(StatePhis.lookup(Phi), FastLoopPreheader);
    ClonedValues[Phi] = FP;
  }
  FH.CreateCondBr(FH.CreateICmpULT(FastIndex, ChunkElems, "cond.slice.more"),
                  FastBodyEntry, FastDone);

  // Disjoint alias scopes for Dst vs Src direct AS2 accesses.
  MDNode *DstScopeList = nullptr, *SrcScopeList = nullptr;
  if (SrcBackingBase) {
    MDBuilder MDB(C);
    MDNode *Dom = MDB.createAnonymousAliasScopeDomain("kwfex cond validated page slice");
    MDNode *DS = MDB.createAnonymousAliasScope(Dom, "dst");
    MDNode *SS = MDB.createAnonymousAliasScope(Dom, "src");
    Metadata *DA[] = {DS};
    Metadata *SA[] = {SS};
    DstScopeList = MDNode::get(C, DA);
    SrcScopeList = MDNode::get(C, SA);
  }
  auto ApplyScopes = [&](Instruction *Mem, bool IsDst) {
    if (!DstScopeList || !SrcScopeList) return;
    Mem->setMetadata(LLVMContext::MD_alias_scope, IsDst ? DstScopeList : SrcScopeList);
    Mem->setMetadata(LLVMContext::MD_noalias, IsDst ? SrcScopeList : DstScopeList);
  };

  // Compute direct AS2 pointers once at top of FastBodyEntry.
  IRBuilder<> EntryFB(FastBodyEntry);
  Value *FastIndex64 = EntryFB.CreateZExt(FastIndex, I64, "cond.slice.idx64");
  DenseMap<Value *, Value *> ClonedPtrIdx;
  if (SteppedPtrMode) {
    for (const CondPtrStepInfo &Info : Shape.PtrSteps) {
      PHINode *FPtrIdx = FastPtrIdx.lookup(Info.Phi);
      Value *FPtrIdxPlus1 = EntryFB.CreateAdd(
          FPtrIdx, ConstantInt::get(I32, 1), Info.Phi->getName() + ".cond.pidx.inc");
      ClonedPtrIdx[Info.Phi] = FPtrIdx;
      for (GetElementPtrInst *G : Info.StepGEPs)
        ClonedPtrIdx[G] = FPtrIdxPlus1;
    }
  }
  Value *DstIdx64 = (SteppedPtrMode && Shape.Dst.Phi)
      ? EntryFB.CreateZExt(FastPtrIdx.lookup(Shape.Dst.Phi), I64, "cond.slice.dst.idx64")
      : FastIndex64;
  Value *SrcIdx64 = (SteppedPtrMode && Shape.Src.Phi)
      ? EntryFB.CreateZExt(FastPtrIdx.lookup(Shape.Src.Phi), I64, "cond.slice.src.idx64")
      : FastIndex64;
  Value *RawDst = EntryFB.CreateInBoundsGEP(
      Shape.Dst.ElementType, DstBackingBase, DstIdx64, "cond.slice.raw.dst");
  Value *RawSrc = SrcBackingBase
      ? EntryFB.CreateInBoundsGEP(Shape.Src.ElementType, SrcBackingBase,
                                  SrcIdx64, "cond.slice.raw.src")
      : nullptr;

  auto HasOnlyRewrittenGuestMemUsers = [&](GetElementPtrInst *GEP) -> bool {
    if (GEP->use_empty()) return true;
    for (User *U : GEP->users()) {
      if (auto *L = dyn_cast<LoadInst>(U)) {
        if (Shape.DstLoads.contains(L) || Shape.SrcLoads.contains(L)) continue;
      } else if (auto *S = dyn_cast<StoreInst>(U)) {
        if (Shape.DstStores.contains(S)) continue;
      }
      return false;
    }
    return true;
  };

  // Clone every instruction of every body block into its FastBB.
  SmallVector<Instruction *, 64> NeedRemap;
  SmallVector<std::pair<Instruction *, Instruction *>, 16> NeedPtrIdxRemap;
  for (BasicBlock *BB : Shape.BodyBlocks) {
    BasicBlock *FastBB = BBMap.lookup(BB);
    IRBuilder<> B(FastBB);
    for (Instruction &I : *BB) {
      if (BB == Header && isa<PHINode>(&I)) continue;
      if (isa<DbgInfoIntrinsic>(&I)) continue;
      if (BB == Latch && &I == Latch->getTerminator()) {
        Value *NextIdx = B.CreateAdd(FastIndex, ConstantInt::get(I32, 1), "cond.slice.next.idx");
        FastIndex->addIncoming(NextIdx, FastLatch);
        B.CreateBr(FastHeader);
        continue;
      }
      if (SteppedPtrMode) {
        if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
          if (AllStepGEPs.contains(GEP)) continue;
          auto *BasePhi = dyn_cast<PHINode>(GEP->getPointerOperand());
          if (GEP->getPointerAddressSpace() == 1 && BasePhi &&
              PtrPhiSet.contains(BasePhi) &&
              HasOnlyRewrittenGuestMemUsers(GEP))
            continue;
        }
        if (AllChainInsts.contains(&I)) {
          if (auto *Sel = dyn_cast<SelectInst>(&I)) {
            Value *Z = ConstantInt::get(I32, 0);
            auto *NewSel = SelectInst::Create(
                ConstantInt::getTrue(C), Z, Z, Sel->getName() + ".pidx");
            B.Insert(NewSel);
            ClonedPtrIdx[Sel] = NewSel;
            NeedPtrIdxRemap.push_back({NewSel, Sel});
            continue;
          }
          if (auto *OldPhi = dyn_cast<PHINode>(&I)) {
            auto *NewPhi = PHINode::Create(
                I32, OldPhi->getNumIncomingValues(), OldPhi->getName() + ".pidx");
            B.Insert(NewPhi);
            ClonedPtrIdx[OldPhi] = NewPhi;
            NeedPtrIdxRemap.push_back({NewPhi, OldPhi});
            continue;
          }
        }
      }
      if (auto *Load = dyn_cast<LoadInst>(&I)) {
        if (pointerAS(Load->getPointerOperand()) == 1) {
          bool IsDst = Shape.DstLoads.contains(Load);
          auto *BL = B.CreateLoad(Load->getType(), IsDst ? RawDst : RawSrc,
                                  Load->getName() + ".backing");
          BL->setAlignment(Load->getAlign());
          ApplyScopes(BL, IsDst);
          ClonedValues[Load] = BL;
          continue;
        }
      } else if (auto *Store = dyn_cast<StoreInst>(&I)) {
        if (Shape.DstStores.contains(Store)) {
          auto *BS = B.CreateStore(Store->getValueOperand(), RawDst);
          BS->setAlignment(Store->getAlign());
          ApplyScopes(BS, true);
          NeedRemap.push_back(BS);
          continue;
        }
      }
      Instruction *Clone = I.clone();
      B.Insert(Clone);
      ClonedValues[&I] = Clone;
      NeedRemap.push_back(Clone);
    }
  }
  // Remap all operands & incoming blocks across all cloned instructions.
  for (Instruction *Clone : NeedRemap) {
    for (unsigned Op = 0; Op != Clone->getNumOperands(); ++Op) {
      Clone->setOperand(Op, loopMappedValue(Clone->getOperand(Op), ClonedValues));
    }
    if (auto *Phi = dyn_cast<PHINode>(Clone)) {
      for (unsigned K = 0; K != Phi->getNumIncomingValues(); ++K) {
        BasicBlock *OldBB = Phi->getIncomingBlock(K);
        if (auto It = BBMap.find(OldBB); It != BBMap.end())
          Phi->setIncomingBlock(K, It->second);
      }
    } else if (auto *Br = dyn_cast<BranchInst>(Clone)) {
      for (unsigned S = 0; S != Br->getNumSuccessors(); ++S) {
        if (auto It = BBMap.find(Br->getSuccessor(S)); It != BBMap.end())
          Br->setSuccessor(S, It->second);
      }
    } else if (auto *Sw = dyn_cast<SwitchInst>(Clone)) {
      if (auto It = BBMap.find(Sw->getDefaultDest()); It != BBMap.end())
        Sw->setDefaultDest(It->second);
      for (auto &Case : Sw->cases()) {
        if (auto It = BBMap.find(Case.getCaseSuccessor()); It != BBMap.end())
          Case.setSuccessor(It->second);
      }
    }
  }
  for (auto &Pair : NeedPtrIdxRemap) {
    Instruction *NewInst = Pair.first;
    Instruction *OldInst = Pair.second;
    if (auto *OldSel = dyn_cast<SelectInst>(OldInst)) {
      auto *NewSel = cast<SelectInst>(NewInst);
      NewSel->setCondition(loopMappedValue(OldSel->getCondition(), ClonedValues));
      NewSel->setTrueValue(ClonedPtrIdx.lookup(OldSel->getTrueValue()));
      NewSel->setFalseValue(ClonedPtrIdx.lookup(OldSel->getFalseValue()));
    } else if (auto *OldPhi = dyn_cast<PHINode>(OldInst)) {
      auto *NewPhi = cast<PHINode>(NewInst);
      for (unsigned K = 0; K != OldPhi->getNumIncomingValues(); ++K) {
        BasicBlock *NewBB = BBMap.lookup(OldPhi->getIncomingBlock(K));
        NewPhi->addIncoming(ClonedPtrIdx.lookup(OldPhi->getIncomingValue(K)), NewBB);
      }
    }
  }
  if (SteppedPtrMode) {
    for (const CondPtrStepInfo &Info : Shape.PtrSteps) {
      Value *Back = Info.Phi->getIncomingValue(Info.Phi->getBasicBlockIndex(Latch));
      FastPtrIdx.lookup(Info.Phi)->addIncoming(ClonedPtrIdx.lookup(Back), FastLatch);
    }
  }
  for (PHINode *Phi : Shape.Phis) {
    if (SteppedPtrMode && PtrPhiSet.contains(Phi)) continue;
    Value *Back = Phi->getIncomingValue(Phi->getBasicBlockIndex(Latch));
    FastPhis.lookup(Phi)->addIncoming(loopMappedValue(Back, ClonedValues), FastLatch);
  }

  // FastDone advances StatePhis (Counter by ChunkElems, ScalarStatePhis directly,
  // stepped pointer PHIs by FastPtrIdx, fixed-step pointer PHIs by ChunkElems)
  // and loops back to Check.
  IRBuilder<> FD(FastDone);
  for (PHINode *Phi : Shape.Phis) {
    if (Phi == Shape.Counter) {
      Value *Step = Phi->getType()->isIntegerTy(32)
          ? static_cast<Value *>(ChunkElems)
          : FD.CreateZExt(ChunkElems, Phi->getType(), "cond.slice.step64");
      Value *Cur = StatePhis.lookup(Phi);
      Value *Next = Shape.CountsDown
          ? FD.CreateSub(Cur, Step, "cond.slice.next.cnt")
          : FD.CreateAdd(Cur, Step, "cond.slice.next.cnt");
      StatePhis.lookup(Phi)->addIncoming(Next, FastDone);
    } else if (ScalarStateSet.contains(Phi)) {
      StatePhis.lookup(Phi)->addIncoming(FastPhis.lookup(Phi), FastDone);
    } else {
      auto *ElemTy = Shape.Dst.ElementType;
      if (Shape.Src.Phi == Phi) ElemTy = Shape.Src.ElementType;
      Value *Adv = SteppedPtrMode
          ? static_cast<Value *>(FastPtrIdx.lookup(Phi))
          : static_cast<Value *>(ChunkElems);
      Value *NextPtr = FD.CreateGEP(ElemTy, StatePhis.lookup(Phi), Adv,
                                    Phi->getName() + ".cond.next");
      StatePhis.lookup(Phi)->addIncoming(NextPtr, FastDone);
    }
  }
  FD.CreateBr(Check);

  // Rewire original Header PHIs: keep Latch backedge, replace Preheader with
  // all fallback edges coming from Check / StepCheck / SliceRequest / ReadSliceCheck / FastInit.
  for (PHINode *Phi : Shape.Phis) {
    Value *LatchVal = Phi->getIncomingValue(Phi->getBasicBlockIndex(Latch));
    while (Phi->getNumIncomingValues()) Phi->removeIncomingValue(0u, false);
    Phi->addIncoming(LatchVal, Latch);
    Phi->addIncoming(StatePhis.lookup(Phi), Check);
    if (StepCheck) Phi->addIncoming(StatePhis.lookup(Phi), StepCheck);
    Phi->addIncoming(StatePhis.lookup(Phi), SliceRequest);
    if (ReadSliceCheck) Phi->addIncoming(StatePhis.lookup(Phi), ReadSliceCheck);
    Phi->addIncoming(StatePhis.lookup(Phi), FastInit);
  }
}

struct WrapAuxStream {
  PHINode *Phi = nullptr;
  Value *ResetBase = nullptr;
  Value *EndBase = nullptr;
  bool EndIsInclusive = false;
  GetElementPtrInst *StepGEP = nullptr;
  SelectInst *WrapSelect = nullptr;
  Type *ElementType = nullptr;
  unsigned ElementBytes = 0;
  SmallPtrSet<LoadInst *, 4> Loads;
};

struct WrapSrcPatternLoop {
  Loop *L = nullptr;
  BasicBlock *Header = nullptr;
  BasicBlock *Preheader = nullptr;
  BasicBlock *Exit = nullptr;
  SmallVector<PHINode *, 8> Phis;
  PHINode *Counter = nullptr;
  Value *CounterBack = nullptr;
  Value *Bound = nullptr;
  bool CountsDown = false;
  bool SignedBound = false;
  PHINode *OxPhi = nullptr;
  SelectInst *OxWrapSelect = nullptr;
  Value *BrushWidth = nullptr;
  PHINode *EndRefPhi = nullptr;
  Value *EndRefBase = nullptr;
  bool EndRefInclusive = false;
  bool ReadsDst = false;
  NestedPageSliceLoop::GuestStream Dst;
  SmallPtrSet<LoadInst *, 4> DstLoads;
  SmallPtrSet<StoreInst *, 4> DstStores;
  SmallVector<WrapAuxStream, 2> Aux;
};

static bool sameWrapCmp(ICmpInst *A, ICmpInst *B, bool &Inverted) {
  if (!A || !B) return false;
  if (A == B) {
    Inverted = false;
    return true;
  }
  auto SameOps = (A->getOperand(0) == B->getOperand(0) &&
                  A->getOperand(1) == B->getOperand(1)) ||
                 (A->getOperand(0) == B->getOperand(1) &&
                  A->getOperand(1) == B->getOperand(0));
  if (!SameOps) return false;
  if (A->getPredicate() == B->getPredicate()) {
    Inverted = false;
    return true;
  }
  if (A->getInversePredicate() == B->getPredicate()) {
    Inverted = true;
    return true;
  }
  return false;
}

static bool isCondHoistablePtrExpr(Value *V, Loop &L,
                                   SmallPtrSetImpl<Instruction *> &Visited) {
  if (L.isLoopInvariant(V)) return pointerAS(V) == 1;
  auto *GEP = dyn_cast<GetElementPtrInst>(V);
  if (!GEP || !L.contains(GEP) || GEP->getPointerAddressSpace() != 1)
    return false;
  if (!isCondHoistablePtrExpr(GEP->getPointerOperand(), L, Visited))
    return false;
  for (Value *Idx : GEP->indices()) {
    if (!isCondHoistableTripExpr(Idx, L, Visited)) return false;
  }
  return true;
}

static bool matchWrapSrcPatternLoop(Loop &L, const DataLayout &DL,
                                    WrapSrcPatternLoop &Out,
                                    std::string &Reason) {
  Out = WrapSrcPatternLoop{};
  if (!L.isInnermost() || L.getBlocks().size() != 1) {
    Reason = "wrap_not_single_block";
    return false;
  }
  BasicBlock *Header = L.getHeader();
  BasicBlock *Preheader = L.getLoopPreheader();
  BasicBlock *Exit = L.getExitBlock();
  if (!Header || !Preheader || !Exit || L.getLoopLatch() != Header) {
    Reason = "wrap_missing_canonical_blocks";
    return false;
  }
  if (!Exit->phis().empty()) {
    Reason = "wrap_exit_has_phis";
    return false;
  }
  auto *PreBr = dyn_cast<BranchInst>(Preheader->getTerminator());
  auto *Br = dyn_cast<BranchInst>(Header->getTerminator());
  if (!PreBr || !PreBr->isUnconditional() || PreBr->getSuccessor(0) != Header ||
      !Br || !Br->isConditional()) {
    Reason = "wrap_bad_branches";
    return false;
  }
  bool ExitOnTrue = false;
  if (Br->getSuccessor(0) == Exit && Br->getSuccessor(1) == Header) ExitOnTrue = true;
  else if (Br->getSuccessor(1) == Exit && Br->getSuccessor(0) == Header) ExitOnTrue = false;
  else {
    Reason = "wrap_bad_exit_edge";
    return false;
  }
  auto *Cmp = dyn_cast<ICmpInst>(Br->getCondition());
  if (!Cmp) {
    Reason = "wrap_latch_not_icmp";
    return false;
  }

  SmallVector<PHINode *, 4> IntNonCounter;
  SmallVector<PHINode *, 4> PtrPhis;
  for (PHINode &Phi : Header->phis()) {
    int PreIdx = Phi.getBasicBlockIndex(Preheader);
    int BackIdx = Phi.getBasicBlockIndex(Header);
    if (PreIdx < 0 || BackIdx < 0 || Phi.getNumIncomingValues() != 2) {
      Reason = "wrap_phi_noncanonical";
      return false;
    }
    Value *Init = Phi.getIncomingValue(PreIdx);
    Value *Back = Phi.getIncomingValue(BackIdx);
    if (!L.isLoopInvariant(Init)) {
      Reason = "wrap_phi_init_not_invariant";
      return false;
    }
    Out.Phis.push_back(&Phi);
    if (Phi.getType()->isPointerTy()) {
      if (pointerAS(&Phi) != 1 || pointerAS(Init) != 1) {
        Reason = "wrap_ptr_phi_not_as1";
        return false;
      }
      PtrPhis.push_back(&Phi);
    } else if (Phi.getType()->isIntegerTy(32) || Phi.getType()->isIntegerTy(64)) {
      bool MatchedCnt = false;
      if (auto *Upd = dyn_cast<BinaryOperator>(Back)) {
        if (Upd->getOpcode() == Instruction::Add &&
            (Upd->getOperand(0) == &Phi || Upd->getOperand(1) == &Phi)) {
          auto *One = dyn_cast<ConstantInt>(
              Upd->getOperand(Upd->getOperand(0) == &Phi ? 1 : 0));
          bool HasCmp = Cmp->getOperand(0) == Upd || Cmp->getOperand(1) == Upd;
          Value *Bnd = HasCmp ? Cmp->getOperand(Cmp->getOperand(0) == Upd ? 1 : 0) : nullptr;
          SmallPtrSet<Instruction *, 8> Vis;
          bool BndOk = Bnd && isCondHoistableTripExpr(Bnd, L, Vis) &&
                       Bnd->getType() == Phi.getType();
          bool IsZeroInit = dyn_cast<ConstantInt>(Init) &&
                            cast<ConstantInt>(Init)->isZero();
          bool SignedLess = (Cmp->getPredicate() == ICmpInst::ICMP_SLT && !ExitOnTrue &&
                             Cmp->getOperand(0) == Upd) ||
                            (Cmp->getPredicate() == ICmpInst::ICMP_SGE && ExitOnTrue &&
                             Cmp->getOperand(0) == Upd) ||
                            (Cmp->getPredicate() == ICmpInst::ICMP_SGT && !ExitOnTrue &&
                             Cmp->getOperand(1) == Upd) ||
                            (Cmp->getPredicate() == ICmpInst::ICMP_SLE && ExitOnTrue &&
                             Cmp->getOperand(1) == Upd);
          bool UnsignedLess = (Cmp->getPredicate() == ICmpInst::ICMP_ULT && !ExitOnTrue &&
                               Cmp->getOperand(0) == Upd) ||
                              (Cmp->getPredicate() == ICmpInst::ICMP_UGE && ExitOnTrue &&
                               Cmp->getOperand(0) == Upd) ||
                              (Cmp->getPredicate() == ICmpInst::ICMP_UGT && !ExitOnTrue &&
                               Cmp->getOperand(1) == Upd) ||
                              (Cmp->getPredicate() == ICmpInst::ICMP_ULE && ExitOnTrue &&
                               Cmp->getOperand(1) == Upd);
          if (One && One->isOne() && HasCmp && BndOk &&
              ((IsZeroInit && (loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_EQ) ||
                               loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE))) ||
               UnsignedLess || SignedLess)) {
            Out.Counter = &Phi; Out.CounterBack = Back; Out.Bound = Bnd;
            Out.CountsDown = false; Out.SignedBound = SignedLess; MatchedCnt = true;
          }
        }
        if (!MatchedCnt) {
          bool IsDec = false;
          if (Upd->getOpcode() == Instruction::Sub && Upd->getOperand(0) == &Phi) {
            auto *One = dyn_cast<ConstantInt>(Upd->getOperand(1));
            IsDec = One && One->isOne();
          } else if (Upd->getOpcode() == Instruction::Add &&
                     (Upd->getOperand(0) == &Phi || Upd->getOperand(1) == &Phi)) {
            auto *M1 = dyn_cast<ConstantInt>(
                Upd->getOperand(Upd->getOperand(0) == &Phi ? 1 : 0));
            IsDec = M1 && M1->isMinusOne();
          }
          bool HasUpd = Cmp->getOperand(0) == Upd || Cmp->getOperand(1) == Upd;
          auto *Z = HasUpd ? dyn_cast<ConstantInt>(
              Cmp->getOperand(Cmp->getOperand(0) == Upd ? 1 : 0)) : nullptr;
          bool HasPhi = Cmp->getOperand(0) == &Phi || Cmp->getOperand(1) == &Phi;
          auto *O = HasPhi ? dyn_cast<ConstantInt>(
              Cmp->getOperand(Cmp->getOperand(0) == &Phi ? 1 : 0)) : nullptr;
          bool CmpEx = loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_EQ) ||
                       loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE);
          if (IsDec && CmpEx && ((Z && Z->isZero()) || (O && O->isOne()))) {
            Out.Counter = &Phi; Out.CounterBack = Back; Out.Bound = Init;
            Out.CountsDown = true; MatchedCnt = true;
          }
        }
      }
      if (!MatchedCnt) IntNonCounter.push_back(&Phi);
    } else {
      Reason = "wrap_phi_type_unsupported";
      return false;
    }
  }
  if (!Out.Counter || IntNonCounter.size() > 1 || PtrPhis.size() < 2 || PtrPhis.size() > 3) {
    unsigned CmpOnPtr = (Cmp->getOperand(0)->getType()->isPointerTy() ||
                         Cmp->getOperand(1)->getType()->isPointerTy()) ? 1u : 0u;
    Reason = "wrap_counts(cnt=" + std::to_string(Out.Counter ? 1 : 0) +
             ",ints=" + std::to_string(IntNonCounter.size()) +
             ",ptrs=" + std::to_string(PtrPhis.size()) +
             ",pred=" + std::to_string(static_cast<unsigned>(Cmp->getPredicate())) +
             ",eot=" + std::to_string(ExitOnTrue ? 1 : 0) +
             ",cp=" + std::to_string(CmpOnPtr) + ")";
    return false;
  }

  // Match optional wrap-index PHI: ox_next = select (ox + 1 == brush_w), 0, ox + 1.
  // When IntNonCounter is empty, Aux streams wrap via EndPtr comparison (StepG == EndBase).
  ICmpInst *OxCmp = nullptr;
  bool ResetOnTrue = true;
  if (IntNonCounter.size() == 1) {
    PHINode *OxPhi = IntNonCounter[0];
    auto *OxSel = dyn_cast<SelectInst>(OxPhi->getIncomingValue(OxPhi->getBasicBlockIndex(Header)));
    if (!OxSel) {
      Reason = "wrap_ox_not_select";
      return false;
    }
    OxCmp = dyn_cast<ICmpInst>(OxSel->getCondition());
    if (!OxCmp) {
      Reason = "wrap_ox_cond_not_icmp";
      return false;
    }
    auto *ZeroC = dyn_cast<ConstantInt>(OxSel->getTrueValue());
    ResetOnTrue = ZeroC && ZeroC->isZero();
    if (!ResetOnTrue) {
      ZeroC = dyn_cast<ConstantInt>(OxSel->getFalseValue());
      if (!ZeroC || !ZeroC->isZero()) {
        Reason = "wrap_ox_reset_not_zero";
        return false;
      }
    }
    Value *OxIncV = ResetOnTrue ? OxSel->getFalseValue() : OxSel->getTrueValue();
    auto *OxInc = dyn_cast<BinaryOperator>(OxIncV);
    if (!OxInc || OxInc->getOpcode() != Instruction::Add ||
        (OxInc->getOperand(0) != OxPhi && OxInc->getOperand(1) != OxPhi)) {
      Reason = "wrap_ox_not_add1";
      return false;
    }
    auto *OxOne = dyn_cast<ConstantInt>(OxInc->getOperand(OxInc->getOperand(0) == OxPhi ? 1 : 0));
    if (!OxOne || !OxOne->isOne()) {
      Reason = "wrap_ox_step_not_1";
      return false;
    }
    bool OxEq = (ResetOnTrue && OxCmp->getPredicate() == ICmpInst::ICMP_EQ) ||
                (!ResetOnTrue && OxCmp->getPredicate() == ICmpInst::ICMP_NE);
    if (!OxEq || (OxCmp->getOperand(0) != OxInc && OxCmp->getOperand(1) != OxInc)) {
      Reason = "wrap_ox_cmp_not_eq_width";
      return false;
    }
    Value *BrushW = OxCmp->getOperand(OxCmp->getOperand(0) == OxInc ? 1 : 0);
    SmallPtrSet<Instruction *, 8> WVis;
    if (!isCondHoistableTripExpr(BrushW, L, WVis) || !BrushW->getType()->isIntegerTy()) {
      Reason = "wrap_brush_width_not_hoistable";
      return false;
    }
    Out.OxPhi = OxPhi;
    Out.OxWrapSelect = OxSel;
    Out.BrushWidth = BrushW;
  }

  // Pre-collect Select-wrapped aux step GEPs so shared end-compare resolves regardless of PHI order.
  DenseMap<Value *, PHINode *> AuxStepToPhi;
  DenseMap<Value *, PHINode *> AuxPhiMap;
  for (PHINode *P : PtrPhis) {
    Value *Back = P->getIncomingValue(P->getBasicBlockIndex(Header));
    if (auto *Sel = dyn_cast<SelectInst>(Back)) {
      if (auto *G = dyn_cast<GetElementPtrInst>(Sel->getTrueValue());
          G && G->getPointerOperand() == P && isUnitGuestPointerStep(G, DL))
        AuxStepToPhi[G] = P;
      if (auto *G = dyn_cast<GetElementPtrInst>(Sel->getFalseValue());
          G && G->getPointerOperand() == P && isUnitGuestPointerStep(G, DL))
        AuxStepToPhi[G] = P;
      AuxPhiMap[P] = P;
    }
  }

  // Classify pointer PHIs: 1 unit-stride Dst + 1..2 Select-wrapped Aux streams.
  PHINode *DstPhi = nullptr;
  SmallPtrSet<GetElementPtrInst *, 8> AllowedGEPs;
  ICmpInst *FirstAuxCmp = nullptr;
  bool FirstAuxResetOnTrue = true;
  Value *FirstEndBase = nullptr;
  bool FirstEndIsInclusive = false;
  for (PHINode *P : PtrPhis) {
    Value *Back = P->getIncomingValue(P->getBasicBlockIndex(Header));
    if (auto *GEP = dyn_cast<GetElementPtrInst>(Back)) {
      if (GEP->getPointerOperand() != P || !isUnitGuestPointerStep(GEP, DL) || DstPhi) {
        Reason = "wrap_dst_ptr_bad";
        return false;
      }
      DstPhi = P;
      AllowedGEPs.insert(GEP);
    } else if (auto *Sel = dyn_cast<SelectInst>(Back)) {
      auto *SCmp = dyn_cast<ICmpInst>(Sel->getCondition());
      if (!SCmp) {
        Reason = "wrap_aux_cond_not_icmp";
        return false;
      }
      bool AuxResetOnTrue = true;
      Value *EndBase = nullptr;
      bool EndIsInclusive = false;
      if (OxCmp) {
        bool Inv = false;
        if (!sameWrapCmp(OxCmp, SCmp, Inv)) {
          Reason = "wrap_aux_cond_mismatch";
          return false;
        }
        AuxResetOnTrue = Inv ? !ResetOnTrue : ResetOnTrue;
      } else if (FirstAuxCmp) {
        bool Inv = false;
        if (!sameWrapCmp(FirstAuxCmp, SCmp, Inv)) {
          Reason = "wrap_aux2_cond_mismatch";
          return false;
        }
        AuxResetOnTrue = Inv ? !FirstAuxResetOnTrue : FirstAuxResetOnTrue;
        EndBase = FirstEndBase;
        EndIsInclusive = FirstEndIsInclusive;
      } else {
        if (SCmp->getPredicate() == ICmpInst::ICMP_EQ) AuxResetOnTrue = true;
        else if (SCmp->getPredicate() == ICmpInst::ICMP_NE) AuxResetOnTrue = false;
        else {
          Reason = "wrap_end_pred_not_eq";
          return false;
        }
      }
      Value *ResetV = AuxResetOnTrue ? Sel->getTrueValue() : Sel->getFalseValue();
      Value *StepV  = AuxResetOnTrue ? Sel->getFalseValue() : Sel->getTrueValue();
      auto *StepG = dyn_cast<GetElementPtrInst>(StepV);
      if (!StepG || StepG->getPointerOperand() != P ||
          !isUnitGuestPointerStep(StepG, DL) ||
          !L.isLoopInvariant(ResetV) || pointerAS(ResetV) != 1) {
        Reason = "wrap_aux_step_or_reset_bad";
        return false;
      }
      if (!OxCmp && !FirstAuxCmp) {
        Value *O0 = SCmp->getOperand(0), *O1 = SCmp->getOperand(1);
        SmallPtrSet<Instruction *, 8> EVis0, EVis1;
        bool H0 = isCondHoistablePtrExpr(O0, L, EVis0);
        bool H1 = isCondHoistablePtrExpr(O1, L, EVis1);
        if (AuxStepToPhi.contains(O0) && H1) {
          EndBase = O1; EndIsInclusive = false; Out.EndRefPhi = AuxStepToPhi.lookup(O0);
        } else if (AuxStepToPhi.contains(O1) && H0) {
          EndBase = O0; EndIsInclusive = false; Out.EndRefPhi = AuxStepToPhi.lookup(O1);
        } else if (AuxPhiMap.contains(O0) && H1) {
          EndBase = O1; EndIsInclusive = true; Out.EndRefPhi = AuxPhiMap.lookup(O0);
        } else if (AuxPhiMap.contains(O1) && H0) {
          EndBase = O0; EndIsInclusive = true; Out.EndRefPhi = AuxPhiMap.lookup(O1);
        } else {
          auto Describe = [&](Value *V) -> const char * {
            if (AuxStepToPhi.contains(V)) return "auxstep";
            if (AuxPhiMap.contains(V)) return "auxphi";
            if (V == DstPhi) return "dstphi";
            if (isa<ConstantInt>(V)) return "cint";
            if (L.isLoopInvariant(V)) return V->getType()->isPointerTy() ? "invp" : "invi";
            if (isa<GetElementPtrInst>(V)) return "gep";
            if (V->getType()->isPointerTy()) return "ptr";
            if (isa<BinaryOperator>(V)) return "bin";
            return "oth";
          };
          Reason = std::string("wrap_end_cmp_unrecognized(") + Describe(O0) + "," + Describe(O1) +
                   ",p=" + std::to_string(static_cast<unsigned>(SCmp->getPredicate())) + ")";
          return false;
        }
        if (auto *EG = dyn_cast<GetElementPtrInst>(EndBase)) AllowedGEPs.insert(EG);
        Out.EndRefBase = EndBase;
        Out.EndRefInclusive = EndIsInclusive;
        FirstAuxCmp = SCmp;
        FirstAuxResetOnTrue = AuxResetOnTrue;
        FirstEndBase = EndBase;
        FirstEndIsInclusive = EndIsInclusive;
      }
      WrapAuxStream A;
      A.Phi = P;
      A.ResetBase = ResetV;
      A.EndBase = EndBase;
      A.EndIsInclusive = EndIsInclusive;
      A.StepGEP = StepG;
      A.WrapSelect = Sel;
      A.ElementType = StepG->getSourceElementType();
      A.ElementBytes = 0;
      for (unsigned B : {1u, 2u, 4u, 8u}) {
        if (hasConstantByteOffset(StepG, DL, B)) {
          A.ElementBytes = B;
          break;
        }
      }
      if (!A.ElementBytes) {
        Reason = "wrap_aux_elem_bad";
        return false;
      }
      AllowedGEPs.insert(StepG);
      Out.Aux.push_back(std::move(A));
    } else {
      Reason = "wrap_ptr_phi_unrecognized";
      return false;
    }
  }
  if (!DstPhi || Out.Aux.empty() || Out.Aux.size() > 2) {
    Reason = "wrap_stream_count_bad";
    return false;
  }

  // Validate instructions and classify loads/stores.
  for (Instruction &I : *Header) {
    if (isa<PHINode>(&I) || isa<DbgInfoIntrinsic>(&I) || &I == Br) continue;
    if (auto *G = dyn_cast<GetElementPtrInst>(&I)) {
      if (G->getPointerAddressSpace() == 1 && !AllowedGEPs.contains(G)) {
        Reason = "wrap_extra_guest_gep";
        return false;
      }
      continue;
    }
    if (auto *Ld = dyn_cast<LoadInst>(&I)) {
      if (Ld->isAtomic() || Ld->isVolatile()) {
        Reason = "wrap_atomic_or_volatile";
        return false;
      }
      unsigned AS = pointerAS(Ld->getPointerOperand());
      if (AS == 1) {
        unsigned AB = guestAccessBytes(Ld->getType());
        if (!AB) { Reason = "wrap_load_type_bad"; return false; }
        if (Ld->getPointerOperand() == DstPhi) {
          if (!Out.Dst.valid())
            Out.Dst = {DstPhi, nullptr, false, Ld->getType(), AB};
          else if (Out.Dst.ElementBytes != AB) {
            Reason = "wrap_dst_width_mismatch"; return false;
          }
          Out.ReadsDst = true;
          Out.DstLoads.insert(Ld);
        } else {
          bool Found = false;
          for (WrapAuxStream &A : Out.Aux) {
            if (Ld->getPointerOperand() == A.Phi && A.ElementBytes == AB) {
              A.ElementType = Ld->getType();
              A.Loads.insert(Ld);
              Found = true;
              break;
            }
          }
          if (!Found) {
            Reason = "wrap_load_ptr_bad(ab=" + std::to_string(AB) +
                     ",is_gep=" + std::to_string(isa<GetElementPtrInst>(Ld->getPointerOperand()) ? 1 : 0) + ")";
            return false;
          }
        }
      } else if (AS != 0 || Ld->getType()->isPointerTy()) {
        Reason = "wrap_bad_private_load";
        return false;
      }
      continue;
    }
    if (auto *St = dyn_cast<StoreInst>(&I)) {
      unsigned AB = guestAccessBytes(St->getValueOperand()->getType());
      if (pointerAS(St->getPointerOperand()) != 1 || St->isAtomic() ||
          St->isVolatile() || !AB || St->getPointerOperand() != DstPhi) {
        Reason = "wrap_bad_store";
        return false;
      }
      if (!Out.Dst.valid())
        Out.Dst = {DstPhi, nullptr, false, St->getValueOperand()->getType(), AB};
      else if (Out.Dst.ElementBytes != AB) {
        Reason = "wrap_dst_store_width_mismatch"; return false;
      }
      Out.DstStores.insert(St);
      continue;
    }
    if (!isa<BinaryOperator>(&I) && !isa<CastInst>(&I) &&
        !isa<CmpInst>(&I) && !isa<SelectInst>(&I) && !isa<FreezeInst>(&I)) {
      Reason = "wrap_bad_inst";
      return false;
    }
    for (User *U : I.users()) {
      auto *UI = dyn_cast<Instruction>(U);
      if (UI && UI->getParent() != Header) {
        Reason = "wrap_value_escapes";
        return false;
      }
    }
  }
  if (Out.DstStores.empty() || !Out.Dst.valid()) {
    Reason = "wrap_no_dst_store";
    return false;
  }
  for (const WrapAuxStream &A : Out.Aux) {
    if (A.Loads.empty()) {
      Reason = "wrap_aux_unused";
      return false;
    }
  }
  Out.L = &L;
  Out.Header = Header;
  Out.Preheader = Preheader;
  Out.Exit = Exit;
  return true;
}

static void buildWrapSrcPatternLoop(Function &F, const WrapSrcPatternLoop &Shape) {
  Module &M = *F.getParent();
  LLVMContext &C = M.getContext();
  Type *I32 = Type::getInt32Ty(C);
  Type *I64 = Type::getInt64Ty(C);
  PointerType *BackingPtrTy = PointerType::get(C, 2);
  FunctionType *SpanTy = FunctionType::get(I32, {I64, I32, I32}, false);
  FunctionCallee ReadSlice = addWasmImport(
      M, "__kwfex_auto_page_slice_read_span", "kwfex_guestva_raw",
      "page_slice_read_span", SpanTy);
  FunctionCallee WriteSlice = addWasmImport(
      M, "__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw",
      "page_slice_write_span", SpanTy);

  BasicBlock *Header = Shape.Header;
  BasicBlock *Preheader = Shape.Preheader;
  BasicBlock *Exit = Shape.Exit;
  BasicBlock *Check = BasicBlock::Create(C, "wrap.slice.check", &F, Header);
  BasicBlock *Ready = BasicBlock::Create(C, "wrap.slice.ready", &F, Header);
  BasicBlock *SliceReq = BasicBlock::Create(C, "wrap.slice.req", &F, Header);
  BasicBlock *FastInit = BasicBlock::Create(C, "wrap.slice.fast.init", &F, Header);
  BasicBlock *FastPre = BasicBlock::Create(C, "wrap.slice.fast.pre", &F, Header);
  BasicBlock *FastHdr = BasicBlock::Create(C, "wrap.slice.fast.hdr", &F, Header);
  BasicBlock *FastBody = BasicBlock::Create(C, "wrap.slice.fast.body", &F, Header);
  BasicBlock *FastDone = BasicBlock::Create(C, "wrap.slice.fast.done", &F, Header);

  IRBuilder<> EntryB(&*F.getEntryBlock().getFirstInsertionPt());
  ArrayType *OffArrTy = ArrayType::get(I64, 4); // [dstW, dstR, aux0R, aux1R]
  AllocaInst *Offsets = EntryB.CreateAlloca(OffArrTy, nullptr, "wrap.slice.offs");

  cast<BranchInst>(Preheader->getTerminator())->setSuccessor(0, Check);

  DenseMap<PHINode *, PHINode *> StatePhis;
  IRBuilder<> CB(Check);
  for (PHINode *Phi : Shape.Phis) {
    PHINode *S = CB.CreatePHI(Phi->getType(), 2, Phi->getName() + ".wrap.state");
    StatePhis[Phi] = S;
    S->addIncoming(Phi->getIncomingValue(Phi->getBasicBlockIndex(Preheader)), Preheader);
  }
  const bool EndPtrMode = (Shape.OxPhi == nullptr);
  PHINode *CntState = StatePhis.lookup(Shape.Counter);
  PHINode *OxState = EndPtrMode ? nullptr : StatePhis.lookup(Shape.OxPhi);
  DenseMap<Value *, Value *> Clones;
  Value *TripBnd = cloneTripExpression(Shape.Bound, *Shape.L, CB, Clones);
  Value *BrushWI32 = nullptr;
  Value *OxStateI32 = nullptr;
  Value *Rem = Shape.CountsDown
      ? static_cast<Value *>(CntState)
      : CB.CreateSub(TripBnd, CntState, "wrap.rem");
  Value *HasRem = Shape.CountsDown
      ? CB.CreateICmpNE(CntState, ConstantInt::get(CntState->getType(), 0))
      : (Shape.SignedBound ? CB.CreateICmpSLT(CntState, TripBnd)
                           : CB.CreateICmpULT(CntState, TripBnd));
  Value *SeedOk = ConstantInt::getTrue(C);
  SmallVector<Value *, 2> EndAuxStartVAs, EndAuxReqBs, EndAuxElems, EndAuxInitIdxs;
  auto MarkSliceVA = [&](Value *V) {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata("kwfex.guestva.page_slice", MDNode::get(C, {}));
  };
  if (!EndPtrMode) {
    Value *BrushW = cloneTripExpression(Shape.BrushWidth, *Shape.L, CB, Clones);
    BrushWI32 = BrushW->getType()->isIntegerTy(32)
        ? BrushW : CB.CreateTrunc(BrushW, I32, "wrap.bw32");
    OxStateI32 = OxState->getType()->isIntegerTy(32)
        ? static_cast<Value *>(OxState) : CB.CreateTrunc(OxState, I32, "wrap.ox32");
    Value *ValidBW = CB.CreateAnd(
        CB.CreateICmpSGT(BrushWI32, ConstantInt::get(I32, 0)),
        CB.CreateICmpSLE(BrushWI32, ConstantInt::get(I32, 4096)));
    Value *ValidOx = CB.CreateAnd(
        CB.CreateICmpSGE(OxStateI32, ConstantInt::get(I32, 0)),
        CB.CreateICmpSLT(OxStateI32, BrushWI32));
    SeedOk = CB.CreateAnd(SeedOk, CB.CreateAnd(ValidBW, ValidOx));
  } else {
    const WrapAuxStream *RefAux = &Shape.Aux[0];
    for (const WrapAuxStream &A : Shape.Aux)
      if (A.Phi == Shape.EndRefPhi) { RefAux = &A; break; }
    Value *RefStartVA = CB.CreatePtrToInt(RefAux->ResetBase, I64, "wrap.end.refstart.va");
    MarkSliceVA(RefStartVA);
    Value *ClonedEnd = cloneTripExpression(Shape.EndRefBase, *Shape.L, CB, Clones);
    Value *RawEndVA = CB.CreatePtrToInt(ClonedEnd, I64, "wrap.end.raw.va");
    MarkSliceVA(RawEndVA);
    Value *RefEndVA = Shape.EndRefInclusive
        ? CB.CreateAdd(RawEndVA, ConstantInt::get(I64, RefAux->ElementBytes))
        : RawEndVA;
    Value *SharedLenB = CB.CreateSub(RefEndVA, RefStartVA);
    Value *SharedInitD = nullptr;
    SeedOk = CB.CreateAnd(SeedOk, CB.CreateICmpUGT(RefEndVA, RefStartVA));
    for (unsigned K = 0; K < Shape.Aux.size(); ++K) {
      const WrapAuxStream &A = Shape.Aux[K];
      unsigned AShift = 0;
      while ((1u << AShift) < A.ElementBytes) ++AShift;
      Value *StartVA = CB.CreatePtrToInt(A.ResetBase, I64, "wrap.end.start.va");
      MarkSliceVA(StartVA);
      Value *InitVA = CB.CreatePtrToInt(StatePhis.lookup(A.Phi), I64, "wrap.end.init.va");
      MarkSliceVA(InitVA);
      Value *LenB = SharedLenB;
      Value *EndVA = CB.CreateAdd(StartVA, LenB);
      Value *InitD = CB.CreateSub(InitVA, StartVA);
      if (!SharedInitD) SharedInitD = InitD;
      Value *AlignMask = ConstantInt::get(I64, A.ElementBytes - 1u);
      Value *AOk = CB.CreateAnd(
          CB.CreateICmpUGT(EndVA, StartVA),
          CB.CreateICmpULE(LenB, ConstantInt::get(I64, 16384)));
      AOk = CB.CreateAnd(AOk, CB.CreateICmpEQ(CB.CreateAnd(LenB, AlignMask), ConstantInt::get(I64, 0)));
      AOk = CB.CreateAnd(AOk, CB.CreateAnd(CB.CreateICmpUGE(InitVA, StartVA),
                                           CB.CreateICmpULT(InitVA, EndVA)));
      AOk = CB.CreateAnd(AOk, CB.CreateICmpEQ(CB.CreateAnd(InitD, AlignMask), ConstantInt::get(I64, 0)));
      if (K > 0) AOk = CB.CreateAnd(AOk, CB.CreateICmpEQ(InitD, SharedInitD));
      SeedOk = CB.CreateAnd(SeedOk, AOk);
      EndAuxStartVAs.push_back(StartVA);
      EndAuxReqBs.push_back(CB.CreateTrunc(LenB, I32, "wrap.end.reqb"));
      EndAuxElems.push_back(CB.CreateTrunc(CB.CreateLShr(LenB, ConstantInt::get(I64, AShift)), I32, "wrap.end.elems"));
      EndAuxInitIdxs.push_back(CB.CreateTrunc(CB.CreateLShr(InitD, ConstantInt::get(I64, AShift)), I32, "wrap.end.initidx"));
    }
  }
  CB.CreateCondBr(HasRem, Ready, Exit);

  IRBuilder<> RB(Ready);
  RB.CreateCondBr(SeedOk, SliceReq, Header);

  IRBuilder<> SB(SliceReq);
  auto *CntTy = cast<IntegerType>(CntState->getType());
  const unsigned MaxChunk = 65536u / Shape.Dst.ElementBytes;
  Value *Cap = ConstantInt::get(CntTy, MaxChunk);
  Value *Capped = SB.CreateSelect(SB.CreateICmpUGT(Rem, Cap), Cap, Rem);
  Value *Cap32 = CntTy->getBitWidth() == 32 ? Capped : SB.CreateTrunc(Capped, I32);
  Value *DstReqB = SB.CreateMul(Cap32, ConstantInt::get(I32, Shape.Dst.ElementBytes));
  Value *DstVA = SB.CreatePtrToInt(StatePhis.lookup(Shape.Dst.Phi), I64, "wrap.dst.va");
  MarkSliceVA(DstVA);
  // Verify each AuxInit == ResetBase + OxState * AuxElemBytes (in OxPhi mode).
  Value *InitMatch = ConstantInt::getTrue(C);
  SmallVector<Value *, 2> AuxVAs, AuxReqBs;
  for (unsigned K = 0; K < Shape.Aux.size(); ++K) {
    if (!EndPtrMode) {
      const WrapAuxStream &A = Shape.Aux[K];
      Value *BaseVA = SB.CreatePtrToInt(A.ResetBase, I64, "wrap.aux.base.va");
      MarkSliceVA(BaseVA);
      Value *CurVA = SB.CreatePtrToInt(StatePhis.lookup(A.Phi), I64, "wrap.aux.cur.va");
      MarkSliceVA(CurVA);
      Value *ExpVA = SB.CreateAdd(
          BaseVA, SB.CreateMul(SB.CreateZExt(OxStateI32, I64),
                               ConstantInt::get(I64, A.ElementBytes)));
      InitMatch = SB.CreateAnd(InitMatch, SB.CreateICmpEQ(CurVA, ExpVA));
      AuxVAs.push_back(BaseVA);
      AuxReqBs.push_back(SB.CreateMul(BrushWI32, ConstantInt::get(I32, A.ElementBytes)));
    } else {
      AuxVAs.push_back(EndAuxStartVAs[K]);
      AuxReqBs.push_back(EndAuxReqBs[K]);
    }
  }
  auto OffPtr = [&](unsigned Idx, IRBuilder<> &B) -> Value * {
    return B.CreateInBoundsGEP(OffArrTy, Offsets,
                               {ConstantInt::get(I32, 0), ConstantInt::get(I32, Idx)});
  };
  for (unsigned Idx = 0; Idx < 4; ++Idx)
    SB.CreateStore(ConstantInt::get(I64, 0), OffPtr(Idx, SB));
  Value *DWB = SB.CreateCall(WriteSlice, {DstVA, DstReqB, SB.CreatePtrToInt(OffPtr(0, SB), I32)});
  DWB = SB.CreateSelect(SB.CreateICmpULE(DWB, DstReqB), DWB, ConstantInt::get(I32, 0));
  Value *SpanB = DWB;
  Value *Ok = SB.CreateAnd(InitMatch, SB.CreateICmpUGT(DWB, ConstantInt::get(I32, 0)));
  if (Shape.ReadsDst) {
    Value *DRB = SB.CreateCall(ReadSlice, {DstVA, DstReqB, SB.CreatePtrToInt(OffPtr(1, SB), I32)});
    DRB = SB.CreateSelect(SB.CreateICmpULE(DRB, DstReqB), DRB, ConstantInt::get(I32, 0));
    Value *SameD = SB.CreateICmpEQ(SB.CreateLoad(I64, OffPtr(0, SB)),
                                   SB.CreateLoad(I64, OffPtr(1, SB)));
    SpanB = SB.CreateSelect(SB.CreateICmpULT(DRB, SpanB), DRB, SpanB);
    Ok = SB.CreateAnd(Ok, SB.CreateAnd(SameD, SB.CreateICmpUGT(SpanB, ConstantInt::get(I32, 0))));
  }
  for (unsigned K = 0; K < Shape.Aux.size(); ++K) {
    Value *AB = SB.CreateCall(ReadSlice, {AuxVAs[K], AuxReqBs[K],
                                          SB.CreatePtrToInt(OffPtr(2 + K, SB), I32)});
    Ok = SB.CreateAnd(Ok, SB.CreateICmpEQ(AB, AuxReqBs[K]));
  }
  SB.CreateCondBr(Ok, FastInit, Header);

  IRBuilder<> FIB(FastInit);
  unsigned EShift = 0;
  while ((1u << EShift) < Shape.Dst.ElementBytes) ++EShift;
  Value *ChunkElems = FIB.CreateLShr(SpanB, ConstantInt::get(I32, EShift), "wrap.chunk.elems");
  Value *ChunkBytes = FIB.CreateShl(ChunkElems, ConstantInt::get(I32, EShift));
  Value *DstOff = FIB.CreateLoad(I64, OffPtr(0, FIB));
  Value *NonOvl = FIB.CreateICmpUGT(ChunkElems, ConstantInt::get(I32, 0));
  auto *DstRoot = cast<Instruction>(FIB.CreateIntToPtr(DstOff, BackingPtrTy, "wrap.dst.root"));
  DstRoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, {}));
  SmallVector<Value *, 2> AuxRoots;
  for (unsigned K = 0; K < Shape.Aux.size(); ++K) {
    Value *AOff = FIB.CreateLoad(I64, OffPtr(2 + K, FIB));
    Value *DstEnd = FIB.CreateAdd(DstOff, FIB.CreateZExt(ChunkBytes, I64));
    Value *AuxEnd = FIB.CreateAdd(AOff, FIB.CreateZExt(AuxReqBs[K], I64));
    Value *Disj = FIB.CreateOr(FIB.CreateICmpULE(DstEnd, AOff),
                               FIB.CreateICmpULE(AuxEnd, DstOff));
    NonOvl = FIB.CreateAnd(NonOvl, Disj);
    auto *ARoot = cast<Instruction>(FIB.CreateIntToPtr(AOff, BackingPtrTy, "wrap.aux.root"));
    ARoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, {}));
    AuxRoots.push_back(ARoot);
  }
  FIB.CreateCondBr(NonOvl, FastPre, Header);
  IRBuilder<>(FastPre).CreateBr(FastHdr);

  IRBuilder<> FH(FastHdr);
  PHINode *FIdx = FH.CreatePHI(I32, 2, "wrap.fidx");
  FIdx->addIncoming(ConstantInt::get(I32, 0), FastPre);
  PHINode *FOx = nullptr;
  SmallVector<PHINode *, 2> FAuxIdxs;
  if (!EndPtrMode) {
    FOx = FH.CreatePHI(Shape.OxPhi->getType(), 2, "wrap.fox");
    FOx->addIncoming(OxState, FastPre);
  } else {
    for (unsigned K = 0; K < Shape.Aux.size(); ++K) {
      PHINode *FA = FH.CreatePHI(I32, 2, "wrap.faux");
      FA->addIncoming(EndAuxInitIdxs[K], FastPre);
      FAuxIdxs.push_back(FA);
    }
  }
  FH.CreateCondBr(FH.CreateICmpULT(FIdx, ChunkElems), FastBody, FastDone);

  MDBuilder MDB(C);
  MDNode *Dom = MDB.createAnonymousAliasScopeDomain("kwfex wrap validated page slice");
  MDNode *DS = MDB.createAnonymousAliasScope(Dom, "dst");
  MDNode *AS = MDB.createAnonymousAliasScope(Dom, "aux");
  MDNode *DList = MDNode::get(C, {DS});
  MDNode *AList = MDNode::get(C, {AS});

  IRBuilder<> FB(FastBody);
  Value *RawDst = FB.CreateGEP(Shape.Dst.ElementType, DstRoot, FB.CreateZExt(FIdx, I64));
  SmallVector<Value *, 2> RawAux;
  if (!EndPtrMode) {
    Value *FOx64 = FB.CreateZExt(FOx, I64);
    for (unsigned K = 0; K < Shape.Aux.size(); ++K)
      RawAux.push_back(FB.CreateGEP(Shape.Aux[K].ElementType, AuxRoots[K], FOx64));
  } else {
    for (unsigned K = 0; K < Shape.Aux.size(); ++K)
      RawAux.push_back(FB.CreateGEP(Shape.Aux[K].ElementType, AuxRoots[K],
                                    FB.CreateZExt(FAuxIdxs[K], I64)));
  }

  SmallPtrSet<Instruction *, 8> SkipInsts;
  if (auto *CBInst = dyn_cast_or_null<Instruction>(Shape.CounterBack))
    SkipInsts.insert(CBInst);
  if (auto *BrI = dyn_cast<BranchInst>(Header->getTerminator());
      BrI && BrI->isConditional())
    if (auto *LatchCmp = dyn_cast<Instruction>(BrI->getCondition()))
      SkipInsts.insert(LatchCmp);
  for (const WrapAuxStream &A : Shape.Aux) {
    SkipInsts.insert(A.StepGEP);
    SkipInsts.insert(A.WrapSelect);
    if (EndPtrMode) {
      if (auto *SC = dyn_cast<Instruction>(A.WrapSelect->getCondition()))
        SkipInsts.insert(SC);
    }
  }
  DenseMap<Value *, Value *> ValMap;
  if (!EndPtrMode) ValMap[Shape.OxPhi] = FOx;
  ValMap[Shape.Counter] = Shape.Counter->getType()->isIntegerTy(32)
      ? static_cast<Value *>(FIdx)
      : FB.CreateZExt(FIdx, Shape.Counter->getType());
  SmallVector<Instruction *, 32> ToRemap;
  for (Instruction &I : *Header) {
    if (isa<PHINode>(&I) || isa<DbgInfoIntrinsic>(&I) || &I == Header->getTerminator()) continue;
    if (SkipInsts.contains(&I)) continue;
    if (auto *G = dyn_cast<GetElementPtrInst>(&I); G && G->getPointerAddressSpace() == 1) continue;
    if (auto *Ld = dyn_cast<LoadInst>(&I); Ld && pointerAS(Ld->getPointerOperand()) == 1) {
      if (Shape.DstLoads.contains(Ld)) {
        auto *BL = FB.CreateLoad(Ld->getType(), RawDst, Ld->getName() + ".backing");
        BL->setAlignment(Ld->getAlign());
        BL->setMetadata(LLVMContext::MD_alias_scope, DList);
        BL->setMetadata(LLVMContext::MD_noalias, AList);
        ValMap[Ld] = BL;
        continue;
      }
      for (unsigned K = 0; K < Shape.Aux.size(); ++K) {
        if (Shape.Aux[K].Loads.contains(Ld)) {
          auto *BL = FB.CreateLoad(Ld->getType(), RawAux[K], Ld->getName() + ".backing");
          BL->setAlignment(Ld->getAlign());
          BL->setMetadata(LLVMContext::MD_alias_scope, AList);
          BL->setMetadata(LLVMContext::MD_noalias, DList);
          ValMap[Ld] = BL;
          break;
        }
      }
      continue;
    }
    if (auto *St = dyn_cast<StoreInst>(&I); St && Shape.DstStores.contains(St)) {
      auto *BS = FB.CreateStore(St->getValueOperand(), RawDst);
      BS->setAlignment(St->getAlign());
      BS->setMetadata(LLVMContext::MD_alias_scope, DList);
      BS->setMetadata(LLVMContext::MD_noalias, AList);
      ToRemap.push_back(BS);
      continue;
    }
    Instruction *Cl = I.clone();
    FB.Insert(Cl);
    ValMap[&I] = Cl;
    ToRemap.push_back(Cl);
  }
  for (Instruction *Cl : ToRemap)
    for (unsigned Op = 0; Op != Cl->getNumOperands(); ++Op)
      Cl->setOperand(Op, loopMappedValue(Cl->getOperand(Op), ValMap));
  FIdx->addIncoming(FB.CreateAdd(FIdx, ConstantInt::get(I32, 1)), FastBody);
  if (!EndPtrMode) {
    FOx->addIncoming(loopMappedValue(Shape.OxWrapSelect, ValMap), FastBody);
  } else {
    for (unsigned K = 0; K < Shape.Aux.size(); ++K) {
      Value *NA = FB.CreateAdd(FAuxIdxs[K], ConstantInt::get(I32, 1));
      Value *NW = FB.CreateSelect(FB.CreateICmpEQ(NA, EndAuxElems[K]),
                                  ConstantInt::get(I32, 0), NA);
      FAuxIdxs[K]->addIncoming(NW, FastBody);
    }
  }
  FB.CreateBr(FastHdr);

  IRBuilder<> FD(FastDone);
  for (PHINode *Phi : Shape.Phis) {
    if (Phi == Shape.Counter) {
      Value *Step = Phi->getType()->isIntegerTy(32)
          ? static_cast<Value *>(ChunkElems)
          : FD.CreateZExt(ChunkElems, Phi->getType());
      Value *Cur = StatePhis.lookup(Phi);
      Value *Next = Shape.CountsDown ? FD.CreateSub(Cur, Step) : FD.CreateAdd(Cur, Step);
      StatePhis.lookup(Phi)->addIncoming(Next, FastDone);
    } else if (!EndPtrMode && Phi == Shape.OxPhi) {
      StatePhis.lookup(Phi)->addIncoming(FOx, FastDone);
    } else if (Phi == Shape.Dst.Phi) {
      StatePhis.lookup(Phi)->addIncoming(
          FD.CreateGEP(Shape.Dst.ElementType, StatePhis.lookup(Phi), ChunkElems), FastDone);
    } else {
      for (unsigned K = 0; K < Shape.Aux.size(); ++K) {
        const WrapAuxStream &A = Shape.Aux[K];
        if (Phi == A.Phi) {
          Value *IdxV = EndPtrMode ? static_cast<Value *>(FAuxIdxs[K])
                                   : static_cast<Value *>(FOx);
          StatePhis.lookup(Phi)->addIncoming(
              FD.CreateGEP(A.ElementType, A.ResetBase, FD.CreateZExt(IdxV, I64)), FastDone);
          break;
        }
      }
    }
  }
  FD.CreateBr(Check);

  for (PHINode *Phi : Shape.Phis) {
    Value *LatchV = Phi->getIncomingValue(Phi->getBasicBlockIndex(Header));
    while (Phi->getNumIncomingValues()) Phi->removeIncomingValue(0u, false);
    Phi->addIncoming(LatchV, Header);
    Phi->addIncoming(StatePhis.lookup(Phi), Ready);
    Phi->addIncoming(StatePhis.lookup(Phi), SliceReq);
    Phi->addIncoming(StatePhis.lookup(Phi), FastInit);
  }
}

struct FixedStrideAccess {
  Instruction *Inst = nullptr;
  PHINode *BasePhi = nullptr;
  uint64_t ByteOff = 0;
  unsigned AccessBytes = 0;
  bool IsStore = false;
  bool IsDst = false;
};

struct FixedStrideLoop {
  Loop *L = nullptr;
  BasicBlock *Header = nullptr;
  BasicBlock *Preheader = nullptr;
  BasicBlock *Exit = nullptr;
  SmallVector<PHINode *, 4> Phis;
  PHINode *Counter = nullptr;
  Value *CounterBack = nullptr;
  Value *Bound = nullptr;
  uint64_t CounterStep = 1;
  bool CountsDown = false;
  bool CountsDownZeroIncl = false;
  bool SignedBound = false;
  PHINode *DstPhi = nullptr;
  PHINode *SrcPhi = nullptr;
  uint64_t StrideBytes = 0;
  uint64_t DstStrideBytes = 0;
  uint64_t SrcStrideBytes = 0;
  bool Backwards = false;
  uint64_t EndOffBytes = 0;
  bool ReadsDst = false;
  SmallVector<FixedStrideAccess, 12> Accesses;
  DenseMap<Instruction *, unsigned> AccessIndex;
};

static bool resolveFixedStridePtr(Value *Ptr, const DataLayout &DL,
                                  const SmallPtrSetImpl<PHINode *> &PtrPhiSet,
                                  PHINode *&OutBase, uint64_t &OutOff) {
  if (!Ptr || pointerAS(Ptr) != 1) return false;
  uint64_t Total = 0;
  Value *Cur = Ptr;
  for (unsigned Depth = 0; Depth < 4; ++Depth) {
    if (auto *P = dyn_cast<PHINode>(Cur); P && PtrPhiSet.contains(P)) {
      OutBase = P;
      OutOff = Total;
      return true;
    }
    auto *GEP = dyn_cast<GetElementPtrInst>(Cur);
    if (!GEP || GEP->getPointerAddressSpace() != 1) return false;
    const unsigned IdxBits = DL.getIndexSizeInBits(1);
    APInt StepOff(IdxBits, 0);
    if (!GEP->accumulateConstantOffset(DL, StepOff) ||
        StepOff.isNegative() || StepOff.getActiveBits() > 16)
      return false;
    Total += StepOff.getZExtValue();
    Cur = GEP->getPointerOperand();
  }
  return false;
}

static bool resolveFixedStridePtrSigned(
    Value *Ptr, const DataLayout &DL,
    const SmallPtrSetImpl<PHINode *> &PtrPhiSet,
    PHINode *&OutBase, int64_t &OutOff) {
  if (!Ptr || pointerAS(Ptr) != 1) return false;
  int64_t Total = 0;
  Value *Cur = Ptr;
  for (unsigned Depth = 0; Depth < 4; ++Depth) {
    if (auto *P = dyn_cast<PHINode>(Cur); P && PtrPhiSet.contains(P)) {
      OutBase = P;
      OutOff = Total;
      return true;
    }
    auto *GEP = dyn_cast<GetElementPtrInst>(Cur);
    if (!GEP || GEP->getPointerAddressSpace() != 1) return false;
    const unsigned IdxBits = DL.getIndexSizeInBits(1);
    APInt StepOff(IdxBits, 0);
    if (!GEP->accumulateConstantOffset(DL, StepOff) ||
        StepOff.getSignificantBits() > 16)
      return false;
    Total += StepOff.getSExtValue();
    if (Total < -64 || Total > 64) return false;
    Cur = GEP->getPointerOperand();
  }
  return false;
}

static bool matchFixedStrideLoop(Loop &L, const DataLayout &DL,
                                 FixedStrideLoop &Out, std::string &Reason) {
  Out.L = nullptr;
  Out.Header = nullptr;
  Out.Preheader = nullptr;
  Out.Exit = nullptr;
  Out.Phis.clear();
  Out.Counter = nullptr;
  Out.CounterBack = nullptr;
  Out.Bound = nullptr;
  Out.CounterStep = 1;
  Out.CountsDown = false;
  Out.CountsDownZeroIncl = false;
  Out.SignedBound = false;
  Out.DstPhi = nullptr;
  Out.SrcPhi = nullptr;
  Out.StrideBytes = 0;
  Out.DstStrideBytes = 0;
  Out.SrcStrideBytes = 0;
  Out.Backwards = false;
  Out.EndOffBytes = 0;
  Out.ReadsDst = false;
  Out.Accesses.clear();
  Out.AccessIndex.clear();
  if (!L.isInnermost() || L.getBlocks().size() != 1) {
    Reason = "fs_not_single_block";
    return false;
  }
  BasicBlock *Header = L.getHeader();
  BasicBlock *Preheader = L.getLoopPreheader();
  BasicBlock *Exit = L.getExitBlock();
  if (!Header || !Preheader || !Exit || L.getLoopLatch() != Header ||
      Exit->getSinglePredecessor() != Header) {
    Reason = "fs_bad_cfg";
    return false;
  }
  auto *Br = dyn_cast<BranchInst>(Header->getTerminator());
  if (!Br || !Br->isConditional()) {
    Reason = "fs_no_cond_br";
    return false;
  }
  auto *Cmp = dyn_cast<ICmpInst>(Br->getCondition());
  if (!Cmp) {
    Reason = "fs_cond_not_icmp";
    return false;
  }
  bool ExitOnTrue = Br->getSuccessor(0) == Exit;
  if (Br->getSuccessor(ExitOnTrue ? 1 : 0) != Header ||
      Br->getSuccessor(ExitOnTrue ? 0 : 1) != Exit) {
    Reason = "fs_bad_exit_edge";
    return false;
  }

  SmallVector<PHINode *, 4> PtrPhis, IntPhis;
  for (PHINode &Phi : Header->phis()) {
    int PreIdx = Phi.getBasicBlockIndex(Preheader);
    int BackIdx = Phi.getBasicBlockIndex(Header);
    if (PreIdx < 0 || BackIdx < 0 || Phi.getNumIncomingValues() != 2 ||
        !L.isLoopInvariant(Phi.getIncomingValue(PreIdx))) {
      Reason = "fs_bad_phi";
      return false;
    }
    if (Phi.getType()->isPointerTy()) {
      if (pointerAS(&Phi) != 1 || pointerAS(Phi.getIncomingValue(PreIdx)) != 1) {
        Reason = "fs_bad_ptr_phi_as";
        return false;
      }
      PtrPhis.push_back(&Phi);
    } else if (Phi.getType()->isIntegerTy(32) || Phi.getType()->isIntegerTy(64)) {
      IntPhis.push_back(&Phi);
    } else {
      Reason = "fs_bad_phi_type";
      return false;
    }
    Out.Phis.push_back(&Phi);
  }

  if (PtrPhis.empty() || PtrPhis.size() > 2 || IntPhis.size() != 1) {
    Reason = "fs_counts(ptrs=" + std::to_string(PtrPhis.size()) +
             ",ints=" + std::to_string(IntPhis.size()) +
             ",pred=" + std::to_string(static_cast<unsigned>(Cmp->getPredicate())) +
             ",eot=" + std::to_string(ExitOnTrue ? 1 : 0) + ")";
    return false;
  }

  // Match the single integer counter PHI (ascending +1 or descending -1).
  PHINode *CntPhi = IntPhis[0];
  Value *CntBack = CntPhi->getIncomingValue(CntPhi->getBasicBlockIndex(Header));
  auto *Upd = dyn_cast<BinaryOperator>(CntBack);
  if (!Upd) {
    Reason = "fs_counter_not_binop";
    return false;
  }
  bool HasUpdCmp = (Cmp->getOperand(0) == Upd || Cmp->getOperand(1) == Upd);
  bool HasPhiCmp = (Cmp->getOperand(0) == CntPhi || Cmp->getOperand(1) == CntPhi);
  bool MatchedCnt = false;
  if (Upd->getOpcode() == Instruction::Add &&
      (Upd->getOperand(0) == CntPhi || Upd->getOperand(1) == CntPhi)) {
    auto *StepC = dyn_cast<ConstantInt>(Upd->getOperand(Upd->getOperand(0) == CntPhi ? 1 : 0));
    uint64_t StepVal = (StepC && StepC->getValue().getActiveBits() <= 8) ? StepC->getZExtValue() : 0;
    bool PosStepOk = (StepVal == 1 || StepVal == 2 || StepVal == 4 || StepVal == 8);
    if (PosStepOk && HasUpdCmp) {
      Value *Bnd = Cmp->getOperand(Cmp->getOperand(0) == Upd ? 1 : 0);
      SmallPtrSet<Instruction *, 8> Vis;
      bool SignedLess = (Cmp->getPredicate() == ICmpInst::ICMP_SLT && !ExitOnTrue &&
                         Cmp->getOperand(0) == Upd);
      bool UnsignedLess = (Cmp->getPredicate() == ICmpInst::ICMP_ULT && !ExitOnTrue &&
                           Cmp->getOperand(0) == Upd);
      bool EqExit = (StepVal == 1) && loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_EQ);
      bool NeExit = (StepVal == 1) && loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE);
      bool TMatch = Bnd && Bnd->getType() == CntPhi->getType();
      bool HoistOk = TMatch && isCondHoistableTripExpr(Bnd, L, Vis);
      if (HoistOk && (SignedLess || UnsignedLess || EqExit || NeExit)) {
        Out.Counter = CntPhi;
        Out.CounterBack = Upd;
        Out.Bound = Bnd;
        Out.CounterStep = StepVal;
        Out.CountsDown = false;
        Out.SignedBound = SignedLess;
        MatchedCnt = true;
      } else {
        Reason = "fs_counter_unrecognized(pred=" +
                 std::to_string(static_cast<unsigned>(Cmp->getPredicate())) +
                 ",eot=" + std::to_string(ExitOnTrue ? 1 : 0) +
                 ",updcmp=1,op0upd=" + std::to_string(Cmp->getOperand(0) == Upd ? 1 : 0) +
                 ",step=" + std::to_string(StepVal) +
                 ",tmatch=" + std::to_string(TMatch ? 1 : 0) +
                 ",hoist=" + std::to_string(HoistOk ? 1 : 0) + ")";
        return false;
      }
    } else if (StepC && StepC->getValue().isNegative() &&
               StepC->getValue().getSignificantBits() <= 16 && HasUpdCmp) {
      uint64_t NegS = static_cast<uint64_t>(-StepC->getSExtValue());
      Value *Other = Cmp->getOperand(Cmp->getOperand(0) == Upd ? 1 : 0);
      auto *BndC = dyn_cast<ConstantInt>(Other);
      bool DownCmpOk = false;
      if (NegS == 1 && BndC && BndC->isZero()) {
        DownCmpOk = (loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_EQ) ||
                     loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE) ||
                     (!ExitOnTrue && Cmp->getOperand(0) == Upd &&
                      (Cmp->getPredicate() == ICmpInst::ICMP_UGT ||
                       Cmp->getPredicate() == ICmpInst::ICMP_SGT)));
      } else if ((NegS == 2 || NegS == 4 || NegS == 8 || NegS == 16) &&
                 BndC && BndC->getValue().getActiveBits() <= 16 &&
                 !ExitOnTrue && Cmp->getOperand(0) == Upd &&
                 Cmp->getPredicate() == ICmpInst::ICMP_UGT) {
        DownCmpOk = true;
      }
      if (DownCmpOk) {
        Out.Counter = CntPhi;
        Out.CounterBack = Upd;
        Out.Bound = BndC;
        Out.CounterStep = NegS;
        Out.CountsDown = true;
        MatchedCnt = true;
      }
    } else if (StepC && StepC->isMinusOne() && HasPhiCmp) {
      Value *Other = Cmp->getOperand(Cmp->getOperand(0) == CntPhi ? 1 : 0);
      auto *BndC = dyn_cast<ConstantInt>(Other);
      if (BndC && BndC->isZero() && !ExitOnTrue &&
          Cmp->getOperand(0) == CntPhi &&
          Cmp->getPredicate() == ICmpInst::ICMP_SGT) {
        Out.Counter = CntPhi;
        Out.CounterBack = Upd;
        Out.Bound = BndC;
        Out.CountsDown = true;
        Out.CountsDownZeroIncl = true;
        MatchedCnt = true;
      } else if (BndC && BndC->isOne() && !ExitOnTrue &&
                 Cmp->getOperand(0) == CntPhi &&
                 Cmp->getPredicate() == ICmpInst::ICMP_SGT) {
        Out.Counter = CntPhi;
        Out.CounterBack = Upd;
        Out.Bound = ConstantInt::get(CntPhi->getType(), 0);
        Out.CountsDown = true;
        Out.CountsDownZeroIncl = false;
        MatchedCnt = true;
      } else if (BndC && BndC->isZero() &&
          (loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_EQ) ||
           loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE))) {
        // Bottom-tested x-- != 0: handled conservatively only for Upd-compare; skip.
        Reason = "fs_down_phi_cmp";
        return false;
      }
    }
  } else if (Upd->getOpcode() == Instruction::Sub && Upd->getOperand(0) == CntPhi) {
    auto *StepC = dyn_cast<ConstantInt>(Upd->getOperand(1));
    if (StepC && StepC->isOne() && HasUpdCmp) {
      Value *Other = Cmp->getOperand(Cmp->getOperand(0) == Upd ? 1 : 0);
      auto *ZeroC = dyn_cast<ConstantInt>(Other);
      bool DownCmpOk = ZeroC && ZeroC->isZero() &&
          (loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_EQ) ||
           loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE) ||
           (!ExitOnTrue && Cmp->getOperand(0) == Upd &&
            (Cmp->getPredicate() == ICmpInst::ICMP_UGT ||
             Cmp->getPredicate() == ICmpInst::ICMP_SGT)));
      if (DownCmpOk) {
        Out.Counter = CntPhi;
        Out.CounterBack = Upd;
        Out.Bound = ZeroC;
        Out.CountsDown = true;
        MatchedCnt = true;
      }
    } else if (StepC && StepC->isOne() && HasPhiCmp) {
      Value *Other = Cmp->getOperand(Cmp->getOperand(0) == CntPhi ? 1 : 0);
      auto *ZeroC = dyn_cast<ConstantInt>(Other);
      if (ZeroC && ZeroC->isZero() && !ExitOnTrue &&
          Cmp->getOperand(0) == CntPhi &&
          Cmp->getPredicate() == ICmpInst::ICMP_SGT) {
        Out.Counter = CntPhi;
        Out.CounterBack = Upd;
        Out.Bound = ZeroC;
        Out.CountsDown = true;
        Out.CountsDownZeroIncl = true;
        MatchedCnt = true;
      }
    }
  }
  if (!MatchedCnt) {
    int64_t StepSigned = 0;
    if (Upd->getOpcode() == Instruction::Add || Upd->getOpcode() == Instruction::Sub) {
      Value *SO = (Upd->getOperand(0) == CntPhi) ? Upd->getOperand(1) : Upd->getOperand(0);
      if (auto *SC = dyn_cast<ConstantInt>(SO); SC && SC->getValue().getActiveBits() <= 16)
        StepSigned = SC->getSExtValue();
      else if (auto *SC = dyn_cast<ConstantInt>(SO); SC && SC->getValue().isNegative() && SC->getValue().getSignificantBits() <= 16)
        StepSigned = SC->getSExtValue();
    }
    int64_t OtherVal = -999;
    if (HasPhiCmp) {
      Value *OV = Cmp->getOperand(Cmp->getOperand(0) == CntPhi ? 1 : 0);
      if (auto *OC = dyn_cast<ConstantInt>(OV); OC && OC->getValue().getSignificantBits() <= 32)
        OtherVal = OC->getSExtValue();
    }
    Reason = "fs_counter_unrecognized(pred=" +
             std::to_string(static_cast<unsigned>(Cmp->getPredicate())) +
             ",eot=" + std::to_string(ExitOnTrue ? 1 : 0) +
             ",updcmp=" + std::to_string(HasUpdCmp ? 1 : 0) +
             ",phicmp=" + std::to_string(HasPhiCmp ? 1 : 0) +
             ",op0phi=" + std::to_string(Cmp->getOperand(0) == CntPhi ? 1 : 0) +
             ",other=" + std::to_string(OtherVal) +
             ",op=" + std::string(Upd->getOpcode() == Instruction::Sub ? "sub" : "add") +
             ",step=" + std::to_string(StepSigned) + ")";
    return false;
  }

  // Every AS1 pointer PHI must step by a constant stride. Allow equal strides
  // (forward non-unit 3..16 excluding 4/8, or backward 1..16) plus forward
  // dual-stride 2-pointer loops (e.g. 24bpp src +3B -> 32bpp dst +4B).
  SmallPtrSet<PHINode *, 4> PtrPhiSet;
  DenseMap<PHINode *, uint64_t> PhiStride;
  uint64_t MaxStride = 0;
  bool AnyNeg = false, AnyPos = false, StridesDiffer = false;
  uint64_t FirstStride = 0;
  for (PHINode *P : PtrPhis) {
    auto *Step = dyn_cast<GetElementPtrInst>(P->getIncomingValue(P->getBasicBlockIndex(Header)));
    if (!Step || Step->getPointerOperand() != P || Step->getPointerAddressSpace() != 1) {
      Reason = "fs_ptr_step_bad";
      return false;
    }
    const unsigned IdxBits = DL.getIndexSizeInBits(1);
    APInt StepOff(IdxBits, 0);
    if (!Step->accumulateConstantOffset(DL, StepOff)) {
      Reason = "fs_ptr_stride_nonconst";
      return false;
    }
    uint64_t S = 0;
    if (StepOff.isNegative()) {
      if (StepOff.getSignificantBits() > 16) {
        Reason = "fs_ptr_stride_neg";
        return false;
      }
      S = static_cast<uint64_t>(-StepOff.getSExtValue());
      AnyNeg = true;
      if (S < 1 || S > 16) {
        Reason = "fs_ptr_stride_neg_range(" + std::to_string(S) + ")";
        return false;
      }
    } else {
      if (StepOff.getActiveBits() > 16) {
        Reason = "fs_ptr_stride_nonconst";
        return false;
      }
      S = StepOff.getZExtValue();
      AnyPos = true;
      if (S < 1 || S > 16) {
        Reason = "fs_ptr_stride_range(" + std::to_string(S) + ")";
        return false;
      }
    }
    if (AnyNeg && AnyPos) {
      Reason = "fs_ptr_stride_dir_mismatch";
      return false;
    }
    if (!FirstStride) FirstStride = S;
    else if (FirstStride != S) StridesDiffer = true;
    if (S > MaxStride) MaxStride = S;
    PhiStride[P] = S;
    PtrPhiSet.insert(P);
  }
  if (StridesDiffer && (AnyNeg || PtrPhis.size() != 2)) {
    Reason = "fs_ptr_stride_mismatch";
    return false;
  }
  if (!StridesDiffer && AnyPos &&
      (FirstStride < 3 || FirstStride == 4 || FirstStride == 8)) {
    Reason = "fs_ptr_stride_range(" + std::to_string(FirstStride) + ")";
    return false;
  }
  const uint64_t CommonStride = MaxStride;
  Out.StrideBytes = MaxStride;
  Out.Backwards = AnyNeg;
  Out.EndOffBytes = MaxStride;

  // Validate instructions and record every guest load/store offset in
  // [0, StrideBytes) (or [-StrideBytes, 0) for pre-decrement backward loops).
  PHINode *DstPhi = nullptr;
  SmallVector<int64_t, 12> RawOffs;
  const int64_t StrideS = static_cast<int64_t>(CommonStride);
  for (Instruction &I : *Header) {
    if (isa<PHINode>(&I) || isa<DbgInfoIntrinsic>(&I) || &I == Br) continue;
    if (auto *G = dyn_cast<GetElementPtrInst>(&I)) {
      if (G->getPointerAddressSpace() == 1) {
        PHINode *Base = nullptr;
        if (Out.Backwards) {
          int64_t SOff = 0;
          if (!resolveFixedStridePtrSigned(G, DL, PtrPhiSet, Base, SOff)) {
            Reason = "fs_extra_guest_gep";
            return false;
          }
        } else {
          uint64_t Off = 0;
          if (!resolveFixedStridePtr(G, DL, PtrPhiSet, Base, Off)) {
            Reason = "fs_extra_guest_gep";
            return false;
          }
        }
      }
      continue;
    }
    if (auto *Ld = dyn_cast<LoadInst>(&I)) {
      if (Ld->isAtomic() || Ld->isVolatile()) {
        Reason = "fs_atomic_or_volatile";
        return false;
      }
      unsigned AS = pointerAS(Ld->getPointerOperand());
      if (AS == 1) {
        unsigned AB = guestAccessBytes(Ld->getType());
        PHINode *Base = nullptr;
        int64_t SOff = 0;
        if (Out.Backwards) {
          if (!AB || !resolveFixedStridePtrSigned(Ld->getPointerOperand(), DL, PtrPhiSet, Base, SOff) ||
              SOff < -StrideS || SOff + static_cast<int64_t>(AB) > StrideS) {
            Reason = "fs_bad_guest_load";
            return false;
          }
        } else {
          uint64_t Off = 0;
          if (!AB || !resolveFixedStridePtr(Ld->getPointerOperand(), DL, PtrPhiSet, Base, Off) ||
              Off + AB > PhiStride.lookup(Base)) {
            Reason = "fs_bad_guest_load";
            return false;
          }
          SOff = static_cast<int64_t>(Off);
        }
        unsigned Idx = static_cast<unsigned>(Out.Accesses.size());
        Out.AccessIndex[Ld] = Idx;
        Out.Accesses.push_back({Ld, Base, static_cast<uint64_t>(SOff >= 0 ? SOff : 0), AB, false, false});
        RawOffs.push_back(SOff);
      } else if (AS != 0 || Ld->getType()->isPointerTy()) {
        Reason = "fs_bad_private_load";
        return false;
      }
      continue;
    }
    if (auto *St = dyn_cast<StoreInst>(&I)) {
      if (St->isAtomic() || St->isVolatile()) {
        Reason = "fs_atomic_or_volatile";
        return false;
      }
      unsigned AB = guestAccessBytes(St->getValueOperand()->getType());
      PHINode *Base = nullptr;
      int64_t SOff = 0;
      if (Out.Backwards) {
        if (pointerAS(St->getPointerOperand()) != 1 || !AB ||
            !resolveFixedStridePtrSigned(St->getPointerOperand(), DL, PtrPhiSet, Base, SOff) ||
            SOff < -StrideS || SOff + static_cast<int64_t>(AB) > StrideS) {
          Reason = "fs_bad_guest_store";
          return false;
        }
      } else {
        uint64_t Off = 0;
        if (pointerAS(St->getPointerOperand()) != 1 || !AB ||
            !resolveFixedStridePtr(St->getPointerOperand(), DL, PtrPhiSet, Base, Off) ||
            Off + AB > PhiStride.lookup(Base)) {
          Reason = "fs_bad_guest_store";
          return false;
        }
        SOff = static_cast<int64_t>(Off);
      }
      if (!DstPhi) DstPhi = Base;
      else if (DstPhi != Base) {
        Reason = "fs_multiple_dst_ptrs";
        return false;
      }
      unsigned Idx = static_cast<unsigned>(Out.Accesses.size());
      Out.AccessIndex[St] = Idx;
      Out.Accesses.push_back({St, Base, static_cast<uint64_t>(SOff >= 0 ? SOff : 0), AB, true, true});
      RawOffs.push_back(SOff);
      continue;
    }
    if (!isa<BinaryOperator>(&I) && !isa<CastInst>(&I) &&
        !isa<CmpInst>(&I) && !isa<SelectInst>(&I) && !isa<FreezeInst>(&I)) {
      Reason = "fs_bad_inst";
      return false;
    }
    if (&I == Out.CounterBack) continue;
    for (User *U : I.users()) {
      auto *UI = dyn_cast<Instruction>(U);
      if (UI && UI->getParent() != Header) {
        Reason = std::string("fs_value_escapes(") + I.getOpcodeName() + ")";
        return false;
      }
    }
  }
  if (!DstPhi) {
    Reason = "fs_no_dst_store";
    return false;
  }
  if (Out.Backwards) {
    bool AllPost = true, AllPre = true;
    for (size_t K = 0; K < Out.Accesses.size(); ++K) {
      int64_t R = RawOffs[K];
      int64_t AB = static_cast<int64_t>(Out.Accesses[K].AccessBytes);
      AllPost &= (R >= 0 && R + AB <= StrideS);
      AllPre &= (R >= -StrideS && R + AB <= 0);
    }
    if (!AllPost && !AllPre) {
      Reason = "fs_back_mixed_off";
      return false;
    }
    Out.EndOffBytes = AllPost ? CommonStride : 0;
    for (size_t K = 0; K < Out.Accesses.size(); ++K)
      Out.Accesses[K].ByteOff = static_cast<uint64_t>(RawOffs[K] + (AllPost ? 0 : StrideS));
  }
  Out.DstPhi = DstPhi;
  Out.DstStrideBytes = PhiStride.lookup(DstPhi);
  for (PHINode *P : PtrPhis) {
    if (P != DstPhi) {
      Out.SrcPhi = P;
      Out.SrcStrideBytes = PhiStride.lookup(P);
    }
  }
  if (!Out.SrcPhi) Out.SrcStrideBytes = Out.DstStrideBytes;
  for (FixedStrideAccess &A : Out.Accesses) {
    if (!A.IsStore) {
      if (A.BasePhi == DstPhi) {
        A.IsDst = true;
        Out.ReadsDst = true;
      } else {
        A.IsDst = false;
      }
    }
  }
  Out.L = &L;
  Out.Header = Header;
  Out.Preheader = Preheader;
  Out.Exit = Exit;
  return true;
}

static bool isPureCopyFixedStride(const FixedStrideLoop &Shape) {
  if (!Shape.SrcPhi || Shape.ReadsDst || Shape.StrideBytes > 16 ||
      Shape.DstStrideBytes != Shape.SrcStrideBytes)
    return false;
  unsigned Loads = 0, Stores = 0;
  uint64_t CovMask = 0;
  SmallPtrSet<LoadInst *, 8> UsedLoads;
  for (const FixedStrideAccess &A : Shape.Accesses) {
    if (!A.IsStore) { ++Loads; continue; }
    ++Stores;
    auto *St = cast<StoreInst>(A.Inst);
    auto *Ld = dyn_cast<LoadInst>(St->getValueOperand());
    if (!Ld || !UsedLoads.insert(Ld).second) return false;
    auto It = Shape.AccessIndex.find(Ld);
    if (It == Shape.AccessIndex.end()) return false;
    const FixedStrideAccess &LA = Shape.Accesses[It->second];
    if (LA.IsDst || LA.IsStore || LA.ByteOff != A.ByteOff ||
        LA.AccessBytes != A.AccessBytes)
      return false;
    for (unsigned B = 0; B < A.AccessBytes; ++B) {
      uint64_t Bit = 1ull << (A.ByteOff + B);
      if (CovMask & Bit) return false;
      CovMask |= Bit;
    }
  }
  uint64_t FullMask = (1ull << Shape.StrideBytes) - 1ull;
  return Stores > 0 && Stores == Loads && CovMask == FullMask;
}

static void buildFixedStrideLoop(Function &F, const FixedStrideLoop &Shape,
                                 bool VectorizableBacking) {
  Module &M = *F.getParent();
  LLVMContext &C = M.getContext();
  Type *I8 = Type::getInt8Ty(C);
  Type *I32 = Type::getInt32Ty(C);
  Type *I64 = Type::getInt64Ty(C);
  const bool PureCopy = isPureCopyFixedStride(Shape);
  PointerType *BackingPtrTy = PointerType::get(C, 2);
  FunctionType *SpanTy = FunctionType::get(I32, {I64, I32, I32}, false);
  FunctionCallee ReadSlice = addWasmImport(
      M, "__kwfex_auto_page_slice_read_span", "kwfex_guestva_raw",
      "page_slice_read_span", SpanTy);
  FunctionCallee WriteSlice = addWasmImport(
      M, "__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw",
      "page_slice_write_span", SpanTy);

  BasicBlock *Header = Shape.Header;
  BasicBlock *Preheader = Shape.Preheader;
  BasicBlock *Exit = Shape.Exit;
  BasicBlock *Check = BasicBlock::Create(C, "fs.slice.check", &F, Header);
  BasicBlock *NoRem = Shape.CountsDown
      ? BasicBlock::Create(C, "fs.slice.norem", &F, Header) : nullptr;
  BasicBlock *SliceReq = BasicBlock::Create(C, "fs.slice.req", &F, Header);
  BasicBlock *FastInit = BasicBlock::Create(C, "fs.slice.fast.init", &F, Header);
  BasicBlock *FastPre = BasicBlock::Create(C, "fs.slice.fast.pre", &F, Header);
  BasicBlock *FastHdr = PureCopy ? nullptr : BasicBlock::Create(C, "fs.slice.fast.hdr", &F, Header);
  BasicBlock *FastBody = PureCopy ? nullptr : BasicBlock::Create(C, "fs.slice.fast.body", &F, Header);
  BasicBlock *FastDone = BasicBlock::Create(C, "fs.slice.fast.done", &F, Header);

  IRBuilder<> EntryB(&*F.getEntryBlock().getFirstInsertionPt());
  ArrayType *OffArrTy = ArrayType::get(I64, 3); // [dstW, dstR, srcR]
  AllocaInst *Offsets = EntryB.CreateAlloca(OffArrTy, nullptr, "fs.slice.offs");
  cast<BranchInst>(Preheader->getTerminator())->setSuccessor(0, Check);

  auto MarkSliceVA = [&](Value *V) {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata("kwfex.guestva.page_slice", MDNode::get(C, {}));
  };
  auto OffPtr = [&](unsigned Idx, IRBuilder<> &B) -> Value * {
    return B.CreateInBoundsGEP(OffArrTy, Offsets,
                               {ConstantInt::get(I32, 0), ConstantInt::get(I32, Idx)});
  };

  DenseMap<PHINode *, PHINode *> StatePhis;
  IRBuilder<> CB(Check);
  for (PHINode *Phi : Shape.Phis) {
    PHINode *S = CB.CreatePHI(Phi->getType(), 2, Phi->getName() + ".fs.state");
    StatePhis[Phi] = S;
    S->addIncoming(Phi->getIncomingValue(Phi->getBasicBlockIndex(Preheader)), Preheader);
  }
  PHINode *IsFirst = nullptr;
  if (NoRem) {
    IsFirst = CB.CreatePHI(Type::getInt1Ty(C), 2, "fs.is.first");
    IsFirst->addIncoming(ConstantInt::getTrue(C), Preheader);
  }
  PHINode *CntState = StatePhis.lookup(Shape.Counter);
  DenseMap<Value *, Value *> Clones;
  Value *TripBnd = cloneTripExpression(Shape.Bound, *Shape.L, CB, Clones);
  auto *CntTy = cast<IntegerType>(CntState->getType());
  Value *Rem = Shape.CountsDown
      ? (Shape.CounterStep > 1
             ? CB.CreateSub(CntState, TripBnd, "fs.down.rem")
             : static_cast<Value *>(CntState))
      : CB.CreateSub(TripBnd, CntState, "fs.rem");
  Value *HasRem = nullptr;
  if (Shape.CountsDownZeroIncl) {
    HasRem = CB.CreateICmpSGE(CntState, ConstantInt::get(CntTy, 0));
  } else if (Shape.CountsDown && Shape.CounterStep > 1) {
    HasRem = CB.CreateAnd(
        CB.CreateICmpUGT(CntState, TripBnd),
        CB.CreateICmpUGE(CntState, ConstantInt::get(CntTy, Shape.CounterStep)));
  } else if (Shape.CountsDown) {
    HasRem = CB.CreateICmpNE(CntState, ConstantInt::get(CntTy, 0));
  } else {
    HasRem = Shape.SignedBound ? CB.CreateICmpSLT(CntState, TripBnd)
                               : CB.CreateICmpULT(CntState, TripBnd);
  }
  // Always exit directly when !HasRem (for CountsDown, fall back only on first trip edge).
  if (NoRem) {
    CB.CreateCondBr(HasRem, SliceReq, NoRem);
    IRBuilder<>(NoRem).CreateCondBr(IsFirst, Header, Exit);
  } else {
    CB.CreateCondBr(HasRem, SliceReq, Exit);
  }
  BasicBlock *ExitPred = NoRem ? NoRem : Check;

  IRBuilder<> SB(SliceReq);
  const uint64_t Stride = Shape.StrideBytes;
  const uint64_t DstStride = Shape.DstStrideBytes ? Shape.DstStrideBytes : Stride;
  const uint64_t SrcStride = Shape.SrcStrideBytes ? Shape.SrcStrideBytes : Stride;
  const bool DualStride = (Shape.SrcPhi && DstStride != SrcStride);
  const uint64_t MaxChunk = 65536u / Stride;
  Value *Cap = ConstantInt::get(CntTy, MaxChunk);
  Value *Capped = nullptr;
  if (Shape.CountsDownZeroIncl) {
    // CntState >= 0 guaranteed here; avoid signed overflow at INT_MAX.
    Capped = SB.CreateSelect(
        SB.CreateICmpSGE(CntState, Cap), Cap,
        SB.CreateAdd(CntState, ConstantInt::get(CntTy, 1)));
  } else {
    Value *RemIters = (Shape.CounterStep == 1)
        ? Rem
        : SB.CreateAdd(
              SB.CreateUDiv(SB.CreateSub(Rem, ConstantInt::get(CntTy, 1)),
                            ConstantInt::get(CntTy, Shape.CounterStep)),
              ConstantInt::get(CntTy, 1), "fs.rem.iters");
    Capped = SB.CreateSelect(SB.CreateICmpUGT(RemIters, Cap), Cap, RemIters);
  }
  Value *Cap32 = CntTy->getBitWidth() == 32 ? Capped : SB.CreateTrunc(Capped, I32);
  Value *ReqBytes = SB.CreateMul(Cap32, ConstantInt::get(I32, Stride));
  Value *DstReqBytes = DualStride ? SB.CreateMul(Cap32, ConstantInt::get(I32, DstStride)) : ReqBytes;
  Value *SrcReqBytes = DualStride ? SB.CreateMul(Cap32, ConstantInt::get(I32, SrcStride)) : ReqBytes;
  Value *DstVA = SB.CreatePtrToInt(StatePhis.lookup(Shape.DstPhi), I64, "fs.dst.va");
  MarkSliceVA(DstVA);
  Value *DstStartVA = DstVA;
  Value *SrcStartVA = nullptr;
  Value *SafeBytes = ReqBytes;
  Value *SafeElems = nullptr;
  Value *Ok = nullptr;
  Value *SpanB = nullptr;
  if (Shape.Backwards) {
    Value *EndOffC = ConstantInt::get(I64, Shape.EndOffBytes);
    Value *DstEndVA = Shape.EndOffBytes ? SB.CreateAdd(DstVA, EndOffC, "fs.dst.end") : DstVA;
    Value *DstRawPO = SB.CreateAnd(DstEndVA, ConstantInt::get(I64, 4095));
    Value *DstPO64 = SB.CreateSelect(
        SB.CreateAnd(SB.CreateICmpEQ(DstRawPO, ConstantInt::get(I64, 0)),
                     SB.CreateICmpUGE(DstEndVA, ConstantInt::get(I64, 4096))),
        ConstantInt::get(I64, 4096), DstRawPO);
    Value *SafeCap = SB.CreateSelect(SB.CreateICmpULT(SB.CreateTrunc(DstPO64, I32), ReqBytes),
                                     SB.CreateTrunc(DstPO64, I32), ReqBytes);
    Value *SrcEndVA = nullptr;
    if (Shape.SrcPhi) {
      Value *SrcVA = SB.CreatePtrToInt(StatePhis.lookup(Shape.SrcPhi), I64, "fs.src.va");
      MarkSliceVA(SrcVA);
      SrcEndVA = Shape.EndOffBytes ? SB.CreateAdd(SrcVA, EndOffC, "fs.src.end") : SrcVA;
      Value *SrcRawPO = SB.CreateAnd(SrcEndVA, ConstantInt::get(I64, 4095));
      Value *SrcPO64 = SB.CreateSelect(
          SB.CreateAnd(SB.CreateICmpEQ(SrcRawPO, ConstantInt::get(I64, 0)),
                       SB.CreateICmpUGE(SrcEndVA, ConstantInt::get(I64, 4096))),
          ConstantInt::get(I64, 4096), SrcRawPO);
      Value *SrcPO32 = SB.CreateTrunc(SrcPO64, I32);
      SafeCap = SB.CreateSelect(SB.CreateICmpULT(SrcPO32, SafeCap), SrcPO32, SafeCap);
    }
    SafeElems = SB.CreateUDiv(SafeCap, ConstantInt::get(I32, Stride), "fs.back.elems");
    SafeBytes = SB.CreateMul(SafeElems, ConstantInt::get(I32, Stride), "fs.back.bytes");
    Value *SafeBytes64 = SB.CreateZExt(SafeBytes, I64);
    DstStartVA = SB.CreateSub(DstEndVA, SafeBytes64, "fs.dst.start");
    if (Shape.SrcPhi)
      SrcStartVA = SB.CreateSub(SrcEndVA, SafeBytes64, "fs.src.start");
    Ok = SB.CreateICmpUGT(SafeElems, ConstantInt::get(I32, 0));
  } else if (Shape.SrcPhi) {
    SrcStartVA = SB.CreatePtrToInt(StatePhis.lookup(Shape.SrcPhi), I64, "fs.src.va");
    MarkSliceVA(SrcStartVA);
  }
  MarkSliceVA(DstStartVA);
  for (unsigned Idx = 0; Idx < 3; ++Idx)
    SB.CreateStore(ConstantInt::get(I64, 0), OffPtr(Idx, SB));
  Value *DWB = SB.CreateCall(WriteSlice, {DstStartVA, DualStride ? DstReqBytes : SafeBytes, SB.CreatePtrToInt(OffPtr(0, SB), I32)});
  Value *DstSpanB = nullptr;
  Value *SrcSpanB = nullptr;
  if (Shape.Backwards) {
    Ok = SB.CreateAnd(Ok, SB.CreateICmpEQ(DWB, SafeBytes));
    SpanB = SafeBytes;
  } else {
    Value *DLim = DualStride ? DstReqBytes : SafeBytes;
    DWB = SB.CreateSelect(SB.CreateICmpULE(DWB, DLim), DWB, ConstantInt::get(I32, 0));
    SpanB = DWB;
    DstSpanB = DWB;
    Ok = SB.CreateICmpUGT(DWB, ConstantInt::get(I32, 0));
  }
  if (Shape.ReadsDst) {
    Value *DLim = DualStride ? DstReqBytes : SafeBytes;
    Value *DRB = SB.CreateCall(ReadSlice, {DstStartVA, DLim, SB.CreatePtrToInt(OffPtr(1, SB), I32)});
    Value *SameD = SB.CreateICmpEQ(SB.CreateLoad(I64, OffPtr(0, SB)),
                                   SB.CreateLoad(I64, OffPtr(1, SB)));
    if (Shape.Backwards) {
      Ok = SB.CreateAnd(Ok, SB.CreateAnd(SameD, SB.CreateICmpEQ(DRB, SafeBytes)));
    } else {
      DRB = SB.CreateSelect(SB.CreateICmpULE(DRB, DLim), DRB, ConstantInt::get(I32, 0));
      SpanB = SB.CreateSelect(SB.CreateICmpULT(DRB, SpanB), DRB, SpanB);
      DstSpanB = SB.CreateSelect(SB.CreateICmpULT(DRB, DstSpanB), DRB, DstSpanB);
      Ok = SB.CreateAnd(Ok, SB.CreateAnd(SameD, SB.CreateICmpUGT(DstSpanB, ConstantInt::get(I32, 0))));
    }
  }
  if (Shape.SrcPhi) {
    MarkSliceVA(SrcStartVA);
    Value *SLim = DualStride ? SrcReqBytes : SafeBytes;
    Value *SRB = SB.CreateCall(ReadSlice, {SrcStartVA, SLim, SB.CreatePtrToInt(OffPtr(2, SB), I32)});
    if (Shape.Backwards) {
      Ok = SB.CreateAnd(Ok, SB.CreateICmpEQ(SRB, SafeBytes));
    } else {
      SRB = SB.CreateSelect(SB.CreateICmpULE(SRB, SLim), SRB, ConstantInt::get(I32, 0));
      SrcSpanB = SRB;
      if (!DualStride) SpanB = SB.CreateSelect(SB.CreateICmpULT(SRB, SpanB), SRB, SpanB);
      Ok = SB.CreateAnd(Ok, SB.CreateICmpUGT(DualStride ? SrcSpanB : SpanB, ConstantInt::get(I32, 0)));
    }
  }
  SB.CreateCondBr(Ok, FastInit, Header);

  IRBuilder<> FIB(FastInit);
  Value *ChunkElems = nullptr;
  Value *ChunkBytes = nullptr;
  Value *DstChunkBytes = nullptr;
  Value *SrcChunkBytes = nullptr;
  if (Shape.Backwards) {
    ChunkElems = SafeElems;
    ChunkBytes = SafeBytes;
    DstChunkBytes = SafeBytes;
    SrcChunkBytes = SafeBytes;
  } else if (DualStride) {
    Value *DE = FIB.CreateUDiv(DstSpanB, ConstantInt::get(I32, DstStride), "fs.dst.elems");
    Value *SE = FIB.CreateUDiv(SrcSpanB, ConstantInt::get(I32, SrcStride), "fs.src.elems");
    ChunkElems = FIB.CreateSelect(FIB.CreateICmpULT(DE, SE), DE, SE, "fs.chunk.elems");
    DstChunkBytes = FIB.CreateMul(ChunkElems, ConstantInt::get(I32, DstStride));
    SrcChunkBytes = FIB.CreateMul(ChunkElems, ConstantInt::get(I32, SrcStride));
    ChunkBytes = DstChunkBytes;
  } else {
    ChunkElems = FIB.CreateUDiv(SpanB, ConstantInt::get(I32, Stride), "fs.chunk.elems");
    ChunkBytes = FIB.CreateMul(ChunkElems, ConstantInt::get(I32, Stride));
    DstChunkBytes = ChunkBytes;
    SrcChunkBytes = ChunkBytes;
  }
  Value *DstOff = FIB.CreateLoad(I64, OffPtr(0, FIB));
  Value *NonOvl = FIB.CreateICmpUGT(ChunkElems, ConstantInt::get(I32, 0));
  auto *DstRoot = cast<Instruction>(FIB.CreateIntToPtr(DstOff, BackingPtrTy, "fs.dst.root"));
  DstRoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, {}));
  Instruction *SrcRoot = nullptr;
  if (Shape.SrcPhi) {
    Value *SOff = FIB.CreateLoad(I64, OffPtr(2, FIB));
    Value *DCB64 = FIB.CreateZExt(DstChunkBytes, I64);
    Value *SCB64 = FIB.CreateZExt(SrcChunkBytes, I64);
    Value *Disj = FIB.CreateOr(FIB.CreateICmpULE(FIB.CreateAdd(DstOff, DCB64), SOff),
                               FIB.CreateICmpULE(FIB.CreateAdd(SOff, SCB64), DstOff));
    if (Shape.Backwards && PureCopy) {
      // Exact backward overlapping memmove: dst >= src on the same physical 4 KiB page.
      Value *SameDelta = FIB.CreateICmpEQ(FIB.CreateSub(DstOff, SOff),
                                          FIB.CreateSub(DstStartVA, SrcStartVA));
      Value *BackOvlOk = FIB.CreateAnd(FIB.CreateICmpUGE(DstStartVA, SrcStartVA), SameDelta);
      NonOvl = FIB.CreateAnd(NonOvl, FIB.CreateOr(Disj, BackOvlOk));
    } else {
      NonOvl = FIB.CreateAnd(NonOvl, Disj);
    }
    SrcRoot = cast<Instruction>(FIB.CreateIntToPtr(SOff, BackingPtrTy, "fs.src.root"));
    SrcRoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, {}));
  }
  FIB.CreateCondBr(NonOvl, FastPre, Header);
  if (PureCopy) {
    IRBuilder<> FPB(FastPre);
    Value *CopyBytes64 = FPB.CreateZExt(ChunkBytes, I64, "fs.copy.bytes64");
    if (Shape.Backwards)
      FPB.CreateMemMove(DstRoot, Align(1), SrcRoot, Align(1), CopyBytes64);
    else
      FPB.CreateMemCpy(DstRoot, Align(1), SrcRoot, Align(1), CopyBytes64);
    FPB.CreateBr(FastDone);
  } else {
    IRBuilder<>(FastPre).CreateBr(FastHdr);

    IRBuilder<> FH(FastHdr);
    PHINode *FIdx = FH.CreatePHI(I32, 2, "fs.fidx");
    FIdx->addIncoming(ConstantInt::get(I32, 0), FastPre);
    FH.CreateCondBr(FH.CreateICmpULT(FIdx, ChunkElems), FastBody, FastDone);

    MDBuilder MDB(C);
    MDNode *Dom = MDB.createAnonymousAliasScopeDomain("kwfex fixed stride page slice");
    MDNode *DS = MDB.createAnonymousAliasScope(Dom, "dst");
    MDNode *SS = MDB.createAnonymousAliasScope(Dom, "src");
    MDNode *DList = MDNode::get(C, {DS});
    MDNode *SList = MDNode::get(C, {SS});

    IRBuilder<> FB(FastBody);
    Value *ElemIdx = Shape.Backwards
        ? FB.CreateSub(FB.CreateSub(ChunkElems, ConstantInt::get(I32, 1)), FIdx)
        : static_cast<Value *>(FIdx);
    Value *ElemIdx64 = FB.CreateZExt(ElemIdx, I64);
    Value *DstElemByteOff = FB.CreateMul(ElemIdx64, ConstantInt::get(I64, DstStride));
    Value *SrcElemByteOff = DualStride
        ? FB.CreateMul(ElemIdx64, ConstantInt::get(I64, SrcStride))
        : DstElemByteOff;
    SmallPtrSet<Instruction *, 4> SkipInsts;
    if (auto *CBInst = dyn_cast_or_null<Instruction>(Shape.CounterBack))
      SkipInsts.insert(CBInst);
    if (auto *BrI = dyn_cast<BranchInst>(Header->getTerminator());
        BrI && BrI->isConditional())
      if (auto *LatchCmp = dyn_cast<Instruction>(BrI->getCondition()))
        SkipInsts.insert(LatchCmp);

    DenseMap<Value *, Value *> ValMap;
    Value *FIdxCnt = CntTy->getBitWidth() == 32 ? static_cast<Value *>(FIdx)
                                                : FB.CreateZExt(FIdx, CntTy);
    Value *FIdxStep = Shape.CounterStep == 1
        ? FIdxCnt
        : FB.CreateMul(FIdxCnt, ConstantInt::get(CntTy, Shape.CounterStep));
    ValMap[Shape.Counter] = Shape.CountsDown
        ? FB.CreateSub(CntState, FIdxStep)
        : FB.CreateAdd(CntState, FIdxStep);

    SmallVector<Instruction *, 32> ToRemap;
    for (Instruction &I : *Header) {
      if (isa<PHINode>(&I) || isa<DbgInfoIntrinsic>(&I) || &I == Header->getTerminator()) continue;
      if (SkipInsts.contains(&I)) continue;
      if (auto *G = dyn_cast<GetElementPtrInst>(&I); G && G->getPointerAddressSpace() == 1) continue;
      if (auto It = Shape.AccessIndex.find(&I); It != Shape.AccessIndex.end()) {
        const FixedStrideAccess &A = Shape.Accesses[It->second];
        Value *Root = A.IsDst ? static_cast<Value *>(DstRoot) : static_cast<Value *>(SrcRoot);
        Value *BaseOff = A.IsDst ? DstElemByteOff : SrcElemByteOff;
        Value *Off = A.ByteOff == 0 ? BaseOff
                                    : FB.CreateAdd(BaseOff, ConstantInt::get(I64, A.ByteOff));
        Value *Ptr = FB.CreateInBoundsGEP(I8, Root, Off);
        if (auto *Ld = dyn_cast<LoadInst>(&I)) {
          auto *BL = FB.CreateLoad(Ld->getType(), Ptr, Ld->getName() + ".backing");
          BL->setAlignment(Ld->getAlign());
          if (Shape.SrcPhi) {
            BL->setMetadata(LLVMContext::MD_alias_scope, A.IsDst ? DList : SList);
            BL->setMetadata(LLVMContext::MD_noalias, A.IsDst ? SList : DList);
          }
          ValMap[Ld] = BL;
        } else if (auto *St = dyn_cast<StoreInst>(&I)) {
          auto *BS = FB.CreateStore(St->getValueOperand(), Ptr);
          BS->setAlignment(St->getAlign());
          if (Shape.SrcPhi) {
            BS->setMetadata(LLVMContext::MD_alias_scope, DList);
            BS->setMetadata(LLVMContext::MD_noalias, SList);
          }
          ToRemap.push_back(BS);
        }
        continue;
      }
      Instruction *Cl = I.clone();
      FB.Insert(Cl);
      ValMap[&I] = Cl;
      ToRemap.push_back(Cl);
    }
    for (Instruction *Cl : ToRemap)
      for (unsigned Op = 0; Op != Cl->getNumOperands(); ++Op)
        Cl->setOperand(Op, loopMappedValue(Cl->getOperand(Op), ValMap));
    FIdx->addIncoming(FB.CreateAdd(FIdx, ConstantInt::get(I32, 1)), FastBody);
    BranchInst *FastBack = FB.CreateBr(FastHdr);
    // Keep stride-3/12 loops scalar (Wasm SIMD128 has no stride-3 gather; VF=4 regressed c24 1.74x).
    setLoopVectorization(FastBack, false, VectorizableBacking);
  }

  IRBuilder<> FD(FastDone);
  for (PHINode *Phi : Shape.Phis) {
    if (Phi == Shape.Counter) {
      Value *Step = CntTy->getBitWidth() == 32 ? static_cast<Value *>(ChunkElems)
                                               : FD.CreateZExt(ChunkElems, CntTy);
      if (Shape.CounterStep != 1)
        Step = FD.CreateMul(Step, ConstantInt::get(CntTy, Shape.CounterStep));
      Value *Cur = StatePhis.lookup(Phi);
      StatePhis.lookup(Phi)->addIncoming(
          Shape.CountsDown ? FD.CreateSub(Cur, Step) : FD.CreateAdd(Cur, Step), FastDone);
    } else if (Phi == Shape.DstPhi || Phi == Shape.SrcPhi) {
      Value *StepBytes = (Phi == Shape.DstPhi) ? DstChunkBytes : SrcChunkBytes;
      Value *StepBytes64 = FD.CreateZExt(StepBytes, I64);
      Value *Delta = Shape.Backwards ? FD.CreateNeg(StepBytes64) : StepBytes64;
      StatePhis.lookup(Phi)->addIncoming(
          FD.CreateGEP(I8, StatePhis.lookup(Phi), Delta), FastDone);
    }
  }
  if (IsFirst) IsFirst->addIncoming(ConstantInt::getFalse(C), FastDone);
  FD.CreateBr(Check);

  for (PHINode *Phi : Shape.Phis) {
    Value *LatchV = Phi->getIncomingValue(Phi->getBasicBlockIndex(Header));
    while (Phi->getNumIncomingValues()) Phi->removeIncomingValue(0u, false);
    Phi->addIncoming(LatchV, Header);
    if (NoRem) Phi->addIncoming(StatePhis.lookup(Phi), NoRem);
    Phi->addIncoming(StatePhis.lookup(Phi), SliceReq);
    Phi->addIncoming(StatePhis.lookup(Phi), FastInit);

    // Rewrite any post-loop uses of Phi or LatchV (e.g. solid_24 exit ptr LCSSA)
    // through an Exit PHI fed by LatchV (Header) and StatePhi (ExitPred -> Exit).
    auto rewriteExternalUses = [&](Value *OrigV) {
      if (!OrigV || isa<Constant>(OrigV)) return;
      SmallVector<Use *, 4> ExtUses;
      for (Use &U : OrigV->uses()) {
        auto *UI = dyn_cast<Instruction>(U.getUser());
        if (!UI || UI->getParent() == Header) continue;
        if (auto *EP = dyn_cast<PHINode>(UI); EP && EP->getParent() == Exit) {
          if (EP->getBasicBlockIndex(ExitPred) < 0)
            EP->addIncoming(StatePhis.lookup(Phi), ExitPred);
          continue;
        }
        ExtUses.push_back(&U);
      }
      if (ExtUses.empty()) return;
      PHINode *ExitVal = PHINode::Create(Phi->getType(), 2,
                                         Phi->getName() + ".fs.exit", Exit->begin());
      ExitVal->addIncoming(OrigV, Header);
      ExitVal->addIncoming(StatePhis.lookup(Phi), ExitPred);
      for (Use *U : ExtUses) U->set(ExitVal);
    };
    rewriteExternalUses(LatchV);
  }
  // Ensure any remaining Exit PHIs (e.g. invariant/constant) carry an edge from ExitPred.
  for (PHINode &ExitPhi : Exit->phis()) {
    if (ExitPhi.getBasicBlockIndex(ExitPred) >= 0) continue;
    int HIdx = ExitPhi.getBasicBlockIndex(Header);
    if (HIdx >= 0)
      ExitPhi.addIncoming(ExitPhi.getIncomingValue(HIdx), ExitPred);
  }
}

struct SubByteReadLoop {
  Loop *L = nullptr;
  BasicBlock *Header = nullptr;
  BasicBlock *Preheader = nullptr;
  BasicBlock *Exit = nullptr;
  PHINode *CntPhi = nullptr;
  Value *CntBack = nullptr;
  Value *Bound = nullptr;
  bool SignedBound = false;
  PHINode *PosPhi = nullptr;
  Value *PosInit = nullptr;
  Value *PosBack = nullptr;
  unsigned BitShift = 0; // 1 (4bpp), 2 (2bpp), or 3 (1bpp)
  Value *DstBase = nullptr;
  Value *SrcBase = nullptr;
  unsigned DstElemBytes = 0;
  Type *DstElemType = nullptr;
  StoreInst *DstStore = nullptr;
  LoadInst *SrcLoad = nullptr;
  GetElementPtrInst *DstGep = nullptr;
  GetElementPtrInst *SrcGep = nullptr;
  SmallVector<std::pair<PHINode *, unsigned>, 4> ExitPhis; // 0=cnt,1=cntBack,2=pos,3=posBack
};

static bool unwrapShiftedPos(Value *Idx, PHINode *PosPhi, unsigned &OutShift) {
  Value *Cur = Idx;
  while (auto *Cast = dyn_cast<CastInst>(Cur)) {
    if (!isa<ZExtInst>(Cast) && !isa<SExtInst>(Cast)) return false;
    Cur = Cast->getOperand(0);
  }
  auto *Shr = dyn_cast<BinaryOperator>(Cur);
  if (!Shr || Shr->getOpcode() != Instruction::LShr ||
      Shr->getOperand(0) != PosPhi)
    return false;
  auto *SC = dyn_cast<ConstantInt>(Shr->getOperand(1));
  if (!SC || SC->getValue().getActiveBits() > 4) return false;
  uint64_t K = SC->getZExtValue();
  if (K != 1 && K != 2 && K != 3) return false;
  OutShift = static_cast<unsigned>(K);
  return true;
}

static bool matchSubByteReadLoop(Loop &L, const DataLayout &DL,
                                 SubByteReadLoop &Out, std::string &Reason) {
  if (!L.isInnermost() || L.getBlocks().size() != 1) {
    Reason = "sb_not_single_block";
    return false;
  }
  BasicBlock *Header = L.getHeader();
  BasicBlock *Preheader = L.getLoopPreheader();
  BasicBlock *Exit = L.getExitBlock();
  if (!Header || !Preheader || !Exit || L.getLoopLatch() != Header ||
      Exit->getSinglePredecessor() != Header) {
    Reason = "sb_bad_cfg";
    return false;
  }
  auto *Br = dyn_cast<BranchInst>(Header->getTerminator());
  if (!Br || !Br->isConditional()) {
    Reason = "sb_no_cond_br";
    return false;
  }
  auto *Cmp = dyn_cast<ICmpInst>(Br->getCondition());
  if (!Cmp || (Br->getSuccessor(0) != Header && Br->getSuccessor(1) != Header)) {
    Reason = "sb_bad_cmp";
    return false;
  }
  bool ExitOnTrue = (Br->getSuccessor(0) == Exit);

  SmallVector<PHINode *, 4> IntPhis;
  for (PHINode &Phi : Header->phis()) {
    if (Phi.getNumIncomingValues() != 2 ||
        Phi.getBasicBlockIndex(Preheader) < 0 ||
        Phi.getBasicBlockIndex(Header) < 0) {
      Reason = "sb_bad_phi";
      return false;
    }
    if (!Phi.getType()->isIntegerTy(32) && !Phi.getType()->isIntegerTy(64)) {
      Reason = "sb_non_int_phi";
      return false;
    }
    IntPhis.push_back(&Phi);
  }
  if (IntPhis.size() != 2) {
    Reason = "sb_need_2_int_phis";
    return false;
  }
  auto isUnitAdd = [&](PHINode *P, Value *&OutUpd) -> bool {
    Value *B = P->getIncomingValue(P->getBasicBlockIndex(Header));
    auto *BO = dyn_cast<BinaryOperator>(B);
    if (!BO || BO->getOpcode() != Instruction::Add) return false;
    if (BO->getOperand(0) == P) {
      auto *C1 = dyn_cast<ConstantInt>(BO->getOperand(1));
      if (C1 && C1->isOne()) { OutUpd = BO; return true; }
    } else if (BO->getOperand(1) == P) {
      auto *C1 = dyn_cast<ConstantInt>(BO->getOperand(0));
      if (C1 && C1->isOne()) { OutUpd = BO; return true; }
    }
    return false;
  };
  PHINode *CntPhi = nullptr, *PosPhi = nullptr;
  Value *CntUpd = nullptr, *PosUpd = nullptr;
  for (unsigned k = 0; k < 2; ++k) {
    PHINode *Cand = IntPhis[k];
    PHINode *Other = IntPhis[1 - k];
    Value *U0 = nullptr, *U1 = nullptr;
    if (!isUnitAdd(Cand, U0) || !isUnitAdd(Other, U1)) continue;
    auto *InitC = dyn_cast<ConstantInt>(Cand->getIncomingValue(Cand->getBasicBlockIndex(Preheader)));
    if (!InitC || !InitC->isZero()) continue;
    if (Cmp->getOperand(0) != U0 && Cmp->getOperand(1) != U0) continue;
    Value *Bnd = Cmp->getOperand(Cmp->getOperand(0) == U0 ? 1 : 0);
    bool SignedLess = (Cmp->getPredicate() == ICmpInst::ICMP_SLT && !ExitOnTrue &&
                       Cmp->getOperand(0) == U0);
    bool UnsignedLess = (Cmp->getPredicate() == ICmpInst::ICMP_ULT && !ExitOnTrue &&
                         Cmp->getOperand(0) == U0);
    bool NeExit = loopLatchExitsOn(Cmp, ExitOnTrue, ICmpInst::ICMP_NE);
    SmallPtrSet<Instruction *, 8> Vis;
    if (!Bnd || Bnd->getType() != Cand->getType() ||
        !isCondHoistableTripExpr(Bnd, L, Vis) ||
        !(SignedLess || UnsignedLess || NeExit))
      continue;
    Value *PInit = Other->getIncomingValue(Other->getBasicBlockIndex(Preheader));
    if (!L.isLoopInvariant(PInit)) continue;
    CntPhi = Cand; CntUpd = U0;
    PosPhi = Other; PosUpd = U1;
    Out.Bound = Bnd;
    Out.SignedBound = SignedLess;
    Out.PosInit = PInit;
    break;
  }
  if (!CntPhi || !PosPhi) {
    Reason = "sb_bad_counters";
    return false;
  }

  LoadInst *SrcLoad = nullptr;
  StoreInst *DstStore = nullptr;
  GetElementPtrInst *SrcGep = nullptr, *DstGep = nullptr;
  unsigned BitShift = 0;
  for (Instruction &I : *Header) {
    if (isa<PHINode>(&I) || isa<DbgInfoIntrinsic>(&I) || &I == Br) continue;
    if (auto *G = dyn_cast<GetElementPtrInst>(&I)) {
      if (G->getPointerAddressSpace() == 1) {
        if (G->getNumIndices() != 1 || !L.isLoopInvariant(G->getPointerOperand())) {
          Reason = "sb_bad_guest_gep";
          return false;
        }
      }
      continue;
    }
    if (auto *Ld = dyn_cast<LoadInst>(&I)) {
      if (Ld->isAtomic() || Ld->isVolatile()) {
        Reason = "sb_atomic_or_volatile";
        return false;
      }
      unsigned AS = pointerAS(Ld->getPointerOperand());
      if (AS == 1) {
        if (SrcLoad || !Ld->getType()->isIntegerTy(8)) {
          Reason = "sb_bad_guest_load";
          return false;
        }
        auto *G = dyn_cast<GetElementPtrInst>(Ld->getPointerOperand());
        if (!G || G->getNumIndices() != 1 ||
            !G->getSourceElementType()->isIntegerTy(8) ||
            !L.isLoopInvariant(G->getPointerOperand()) ||
            !unwrapShiftedPos(*G->idx_begin(), PosPhi, BitShift)) {
          Reason = "sb_bad_src_index";
          return false;
        }
        SrcLoad = Ld;
        SrcGep = G;
      } else if (AS != 0 || Ld->getType()->isPointerTy()) {
        Reason = "sb_bad_private_load";
        return false;
      } else if (!L.isLoopInvariant(Ld->getPointerOperand())) {
        const Value *Obj = getUnderlyingObject(Ld->getPointerOperand());
        if (!isa<AllocaInst>(Obj) &&
            !(isa<GlobalVariable>(Obj) && cast<GlobalVariable>(Obj)->isConstant())) {
          Reason = "sb_bad_private_lut";
          return false;
        }
      }
      continue;
    }
    if (auto *St = dyn_cast<StoreInst>(&I)) {
      if (DstStore || St->isAtomic() || St->isVolatile() ||
          pointerAS(St->getPointerOperand()) != 1) {
        Reason = "sb_bad_guest_store";
        return false;
      }
      unsigned AB = guestAccessBytes(St->getValueOperand()->getType());
      auto *G = dyn_cast<GetElementPtrInst>(St->getPointerOperand());
      if (!AB || !G || G->getNumIndices() != 1 ||
          !L.isLoopInvariant(G->getPointerOperand()) ||
          *G->idx_begin() != CntPhi ||
          DL.getTypeStoreSize(G->getSourceElementType()) != AB) {
        Reason = "sb_bad_dst_index";
        return false;
      }
      DstStore = St;
      DstGep = G;
      Out.DstElemBytes = AB;
      Out.DstElemType = St->getValueOperand()->getType();
      continue;
    }
    if (!isa<BinaryOperator>(&I) && !isa<CastInst>(&I) &&
        !isa<CmpInst>(&I) && !isa<SelectInst>(&I) && !isa<FreezeInst>(&I)) {
      Reason = "sb_bad_inst";
      return false;
    }
    if (&I == CntUpd || &I == PosUpd) continue;
    for (User *U : I.users()) {
      auto *UI = dyn_cast<Instruction>(U);
      if (UI && UI->getParent() != Header) {
        Reason = "sb_value_escapes";
        return false;
      }
    }
  }
  if (!SrcLoad || !DstStore) {
    Reason = "sb_missing_src_or_dst";
    return false;
  }
  for (PHINode &EP : Exit->phis()) {
    if (EP.getNumIncomingValues() != 1 || EP.getIncomingBlock(0) != Header) {
      Reason = "sb_exit_phi_shape";
      return false;
    }
    Value *EV = EP.getIncomingValue(0);
    if (EV == CntPhi) Out.ExitPhis.push_back({&EP, 0});
    else if (EV == CntUpd) Out.ExitPhis.push_back({&EP, 1});
    else if (EV == PosPhi) Out.ExitPhis.push_back({&EP, 2});
    else if (EV == PosUpd) Out.ExitPhis.push_back({&EP, 3});
    else {
      Reason = "sb_exit_phi_val";
      return false;
    }
  }
  Out.L = &L;
  Out.Header = Header;
  Out.Preheader = Preheader;
  Out.Exit = Exit;
  Out.CntPhi = CntPhi;
  Out.CntBack = CntUpd;
  Out.PosPhi = PosPhi;
  Out.PosBack = PosUpd;
  Out.BitShift = BitShift;
  Out.DstBase = DstGep->getPointerOperand();
  Out.SrcBase = SrcGep->getPointerOperand();
  Out.DstStore = DstStore;
  Out.SrcLoad = SrcLoad;
  Out.DstGep = DstGep;
  Out.SrcGep = SrcGep;
  return true;
}

static void buildSubByteReadLoop(Function &F, const SubByteReadLoop &Shape) {
  Module &M = *F.getParent();
  LLVMContext &C = F.getContext();
  Type *I8 = Type::getInt8Ty(C);
  Type *I32 = Type::getInt32Ty(C);
  Type *I64 = Type::getInt64Ty(C);
  PointerType *BackingPtrTy = PointerType::get(C, 2);

  FunctionType *SliceTy = FunctionType::get(I32, {I64, I32, I32}, false);
  FunctionCallee WriteSlice = addWasmImport(
      M, "__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw",
      "page_slice_write_span", SliceTy);
  FunctionCallee ReadSlice = addWasmImport(
      M, "__kwfex_auto_page_slice_read_span", "kwfex_guestva_raw",
      "page_slice_read_span", SliceTy);

  BasicBlock *Preheader = Shape.Preheader;
  BasicBlock *Header = Shape.Header;
  BasicBlock *Exit = Shape.Exit;
  BasicBlock *Check = BasicBlock::Create(C, "sb.slice.check", &F, Header);
  BasicBlock *FastInit = BasicBlock::Create(C, "sb.slice.fast.init", &F, Header);
  BasicBlock *FastHdr = BasicBlock::Create(C, "sb.slice.fast.hdr", &F, Header);
  BasicBlock *FastBody = BasicBlock::Create(C, "sb.slice.fast.body", &F, Header);

  IRBuilder<> EntryB(&*F.getEntryBlock().getFirstInsertionPt());
  ArrayType *OffArrTy = ArrayType::get(I64, 2);
  AllocaInst *Offsets = EntryB.CreateAlloca(OffArrTy, nullptr, "sb.slice.offs");
  auto OffPtr = [&](unsigned Idx, IRBuilder<> &B) -> Value * {
    return B.CreateInBoundsGEP(OffArrTy, Offsets,
                               {ConstantInt::get(I32, 0), ConstantInt::get(I32, Idx)});
  };
  auto MarkSliceVA = [&](Value *V) {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata("kwfex.guestva.page_slice", MDNode::get(C, {}));
  };

  cast<BranchInst>(Preheader->getTerminator())->setSuccessor(0, Check);
  IRBuilder<> CB(Check);
  DenseMap<Value *, Value *> Clones;
  Value *TripBnd = cloneTripExpression(Shape.Bound, *Shape.L, CB, Clones);
  auto *CntTy = cast<IntegerType>(Shape.CntPhi->getType());
  auto *PosTy = cast<IntegerType>(Shape.PosPhi->getType());
  Value *PosOk = Shape.SignedBound
      ? CB.CreateICmpSGT(TripBnd, ConstantInt::get(CntTy, 0))
      : CB.CreateICmpNE(TripBnd, ConstantInt::get(CntTy, 0));
  Value *Cap = ConstantInt::get(CntTy, 65536u / Shape.DstElemBytes);
  Value *InCap = CB.CreateICmpULE(TripBnd, Cap);
  Value *Cap32 = CntTy->getBitWidth() == 32 ? TripBnd : CB.CreateTrunc(TripBnd, I32);
  Value *DstReqBytes = CB.CreateMul(Cap32, ConstantInt::get(I32, Shape.DstElemBytes));
  Value *PosInitPos = Shape.PosInit;
  Value *Pos0_64 = PosTy->getBitWidth() == 64
      ? PosInitPos : CB.CreateZExt(PosInitPos, I64);
  Value *LastIdx64 = CB.CreateZExt(CB.CreateSub(Cap32, ConstantInt::get(I32, 1)), I64);
  Value *SrcByte0 = CB.CreateLShr(Pos0_64, ConstantInt::get(I64, Shape.BitShift));
  Value *SrcByteLast = CB.CreateLShr(CB.CreateAdd(Pos0_64, LastIdx64),
                                     ConstantInt::get(I64, Shape.BitShift));
  Value *SrcReqBytes = CB.CreateTrunc(
      CB.CreateAdd(CB.CreateSub(SrcByteLast, SrcByte0), ConstantInt::get(I64, 1)), I32);
  Value *DstVA = CB.CreatePtrToInt(Shape.DstBase, I64, "sb.dst.va");
  MarkSliceVA(DstVA);
  Value *SrcBaseVA = CB.CreatePtrToInt(Shape.SrcBase, I64, "sb.src.base.va");
  MarkSliceVA(SrcBaseVA);
  Value *SrcStartVA = CB.CreateAdd(SrcBaseVA, SrcByte0, "sb.src.va");
  MarkSliceVA(SrcStartVA);
  CB.CreateStore(ConstantInt::get(I64, 0), OffPtr(0, CB));
  CB.CreateStore(ConstantInt::get(I64, 0), OffPtr(1, CB));
  Value *DWB = CB.CreateCall(WriteSlice, {DstVA, DstReqBytes, CB.CreatePtrToInt(OffPtr(0, CB), I32)});
  Value *SRB = CB.CreateCall(ReadSlice, {SrcStartVA, SrcReqBytes, CB.CreatePtrToInt(OffPtr(1, CB), I32)});
  Value *DstOff = CB.CreateLoad(I64, OffPtr(0, CB));
  Value *SrcOff = CB.CreateLoad(I64, OffPtr(1, CB));
  Value *DCB64 = CB.CreateZExt(DstReqBytes, I64);
  Value *SCB64 = CB.CreateZExt(SrcReqBytes, I64);
  Value *Disj = CB.CreateOr(CB.CreateICmpULE(CB.CreateAdd(DstOff, DCB64), SrcOff),
                            CB.CreateICmpULE(CB.CreateAdd(SrcOff, SCB64), DstOff));
  Value *Ok = CB.CreateAnd(CB.CreateAnd(PosOk, InCap),
                           CB.CreateAnd(CB.CreateAnd(CB.CreateICmpEQ(DWB, DstReqBytes),
                                                     CB.CreateICmpEQ(SRB, SrcReqBytes)),
                                        Disj));
  CB.CreateCondBr(Ok, FastInit, Header);

  IRBuilder<> FIB(FastInit);
  auto *DstRoot = cast<Instruction>(FIB.CreateIntToPtr(DstOff, BackingPtrTy, "sb.dst.root"));
  DstRoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, {}));
  auto *SrcRoot = cast<Instruction>(FIB.CreateIntToPtr(SrcOff, BackingPtrTy, "sb.src.root"));
  SrcRoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, {}));
  FIB.CreateBr(FastHdr);

  IRBuilder<> FH(FastHdr);
  PHINode *FIdx = FH.CreatePHI(I32, 2, "sb.fidx");
  FIdx->addIncoming(ConstantInt::get(I32, 0), FastInit);
  FH.CreateCondBr(FH.CreateICmpULT(FIdx, Cap32), FastBody, Exit);

  IRBuilder<> FB(FastBody);
  DenseMap<Value *, Value *> ValMap;
  Value *FIdxCnt = CntTy->getBitWidth() == 32 ? static_cast<Value *>(FIdx)
                                              : FB.CreateZExt(FIdx, CntTy);
  Value *FIdxPos = PosTy->getBitWidth() == 32 ? static_cast<Value *>(FIdx)
                                              : FB.CreateZExt(FIdx, PosTy);
  Value *CurPos = FB.CreateAdd(PosInitPos, FIdxPos);
  ValMap[Shape.CntPhi] = FIdxCnt;
  ValMap[Shape.PosPhi] = CurPos;

  SmallVector<Instruction *, 32> ToRemap;
  for (Instruction &I : *Header) {
    if (isa<PHINode>(&I) || isa<DbgInfoIntrinsic>(&I) || &I == Header->getTerminator()) continue;
    if (&I == Shape.CntBack || &I == Shape.PosBack) continue;
    if (&I == Shape.DstGep || &I == Shape.SrcGep) continue;
    if (&I == Shape.SrcLoad) {
      Value *CurPos64 = PosTy->getBitWidth() == 64 ? CurPos : FB.CreateZExt(CurPos, I64);
      Value *BIdx = FB.CreateSub(
          FB.CreateLShr(CurPos64, ConstantInt::get(I64, Shape.BitShift)), SrcByte0);
      Value *SPtr = FB.CreateGEP(I8, SrcRoot, BIdx);
      auto *BL = FB.CreateLoad(I8, SPtr, Shape.SrcLoad->getName() + ".backing");
      BL->setAlignment(Align(1));
      ValMap[Shape.SrcLoad] = BL;
      continue;
    }
    if (&I == Shape.DstStore) {
      Value *DPtr = FB.CreateGEP(Shape.DstElemType, DstRoot, FIdx);
      auto *BS = FB.CreateStore(Shape.DstStore->getValueOperand(), DPtr);
      BS->setAlignment(Shape.DstStore->getAlign());
      ToRemap.push_back(BS);
      continue;
    }
    if (auto *BrI = dyn_cast<BranchInst>(Header->getTerminator());
        BrI && &I == BrI->getCondition())
      continue;
    Instruction *Cl = I.clone();
    FB.Insert(Cl);
    ValMap[&I] = Cl;
    ToRemap.push_back(Cl);
  }
  for (Instruction *Cl : ToRemap)
    for (unsigned Op = 0; Op != Cl->getNumOperands(); ++Op)
      Cl->setOperand(Op, loopMappedValue(Cl->getOperand(Op), ValMap));
  FIdx->addIncoming(FB.CreateAdd(FIdx, ConstantInt::get(I32, 1)), FastBody);
  BranchInst *FastBack = FB.CreateBr(FastHdr);
  setLoopVectorization(FastBack, false, true);

  Shape.CntPhi->setIncomingValue(Shape.CntPhi->getBasicBlockIndex(Preheader),
                                 ConstantInt::get(CntTy, 0));
  Shape.CntPhi->setIncomingBlock(Shape.CntPhi->getBasicBlockIndex(Preheader), Check);
  Shape.PosPhi->setIncomingBlock(Shape.PosPhi->getBasicBlockIndex(Preheader), Check);
  if (!Shape.ExitPhis.empty()) {
    IRBuilder<> EB(FastInit->getTerminator());
    Value *CapCnt = CntTy->getBitWidth() == 32 ? static_cast<Value *>(Cap32)
                                               : EB.CreateZExt(Cap32, CntTy);
    Value *CapPos = PosTy->getBitWidth() == 32 ? static_cast<Value *>(Cap32)
                                               : EB.CreateZExt(Cap32, PosTy);
    Value *EndPos = EB.CreateAdd(PosInitPos, CapPos);
    for (auto &Pair : Shape.ExitPhis) {
      PHINode *EP = Pair.first;
      Value *FV = nullptr;
      if (Pair.second == 0) FV = EB.CreateSub(CapCnt, ConstantInt::get(CntTy, 1));
      else if (Pair.second == 1) FV = CapCnt;
      else if (Pair.second == 2) FV = EB.CreateSub(EndPos, ConstantInt::get(PosTy, 1));
      else FV = EndPos;
      EP->addIncoming(FV, FastHdr);
    }
  }
}

struct Nibble4bppReadLoop {
  Loop *L = nullptr;
  BasicBlock *Header = nullptr;
  BasicBlock *Preheader = nullptr;
  BasicBlock *Latch = nullptr;
  BasicBlock *Exit = nullptr;
  BasicBlock *OddBB = nullptr;
  BasicBlock *EvenBB = nullptr;
  PHINode *CntPhi = nullptr;
  Value *CntBack = nullptr;
  PHINode *PosPhi = nullptr;
  Value *PosInit = nullptr;
  Value *PosBack = nullptr;
  PHINode *SrcPhi = nullptr;
  Value *SrcInit = nullptr;
  Value *Bound = nullptr;
  bool SignedBound = false;
  Value *DstBase = nullptr;
  Value *LutBase = nullptr;
  Align DstAlign = Align(4);
  Align LutAlign = Align(4);
  SmallVector<std::pair<PHINode *, unsigned>, 4> ExitPhis; // 0=cnt,1=cntBack
};

static bool matchNibble4bppReadLoop(Loop &L, const DataLayout &DL,
                                    Nibble4bppReadLoop &Out) {
  if (!L.isInnermost() || L.getBlocks().size() != 4) return false;
  BasicBlock *Header = L.getHeader();
  BasicBlock *Preheader = L.getLoopPreheader();
  BasicBlock *Latch = L.getLoopLatch();
  BasicBlock *Exit = L.getExitBlock();
  if (!Header || !Preheader || !Latch || !Exit ||
      Latch == Header || Exit->getSinglePredecessor() != Latch)
    return false;

  // Header must branch on ((pos & 1) == 0) -> EvenBB, else OddBB.
  auto *HBr = dyn_cast<BranchInst>(Header->getTerminator());
  if (!HBr || !HBr->isConditional()) return false;
  auto *HCmp = dyn_cast<ICmpInst>(HBr->getCondition());
  if (!HCmp || HCmp->getPredicate() != ICmpInst::ICMP_EQ) return false;
  auto *CZero = dyn_cast<ConstantInt>(HCmp->getOperand(1));
  auto *HAnd = dyn_cast<BinaryOperator>(HCmp->getOperand(0));
  if (!CZero || !CZero->isZero() || !HAnd || HAnd->getOpcode() != Instruction::And)
    return false;
  auto *COne = dyn_cast<ConstantInt>(HAnd->getOperand(1));
  auto *PosPhi = dyn_cast<PHINode>(HAnd->getOperand(0));
  if (!COne || !COne->isOne() || !PosPhi || PosPhi->getParent() != Header ||
      !PosPhi->getType()->isIntegerTy(32))
    return false;
  BasicBlock *EvenBB = HBr->getSuccessor(0);
  BasicBlock *OddBB = HBr->getSuccessor(1);
  if (EvenBB == OddBB || EvenBB->getSinglePredecessor() != Header ||
      OddBB->getSinglePredecessor() != Header ||
      EvenBB->getSingleSuccessor() != Latch ||
      OddBB->getSingleSuccessor() != Latch)
    return false;

  // Identify exactly 3 PHIs in Header: CntPhi (i64/i32 0,+1), PosPhi (i32 +1), SrcPhi (AS1 ptr).
  PHINode *CntPhi = nullptr, *SrcPhi = nullptr;
  for (PHINode &P : Header->phis()) {
    if (P.getNumIncomingValues() != 2 ||
        P.getBasicBlockIndex(Preheader) < 0 ||
        P.getBasicBlockIndex(Latch) < 0)
      return false;
    if (&P == PosPhi) continue;
    if (P.getType()->isPointerTy() && pointerAS(&P) == 1 && !SrcPhi) SrcPhi = &P;
    else if ((P.getType()->isIntegerTy(32) || P.getType()->isIntegerTy(64)) && !CntPhi) CntPhi = &P;
    else return false;
  }
  if (!CntPhi || !SrcPhi) return false;
  auto *PInit = PosPhi->getIncomingValue(PosPhi->getBasicBlockIndex(Preheader));
  auto *PBack = dyn_cast<BinaryOperator>(PosPhi->getIncomingValue(PosPhi->getBasicBlockIndex(Latch)));
  if (!PBack || PBack->getOpcode() != Instruction::Add || PBack->getOperand(0) != PosPhi ||
      !isa<ConstantInt>(PBack->getOperand(1)) || !cast<ConstantInt>(PBack->getOperand(1))->isOne() ||
      !L.isLoopInvariant(PInit))
    return false;
  auto *CInit = dyn_cast<ConstantInt>(CntPhi->getIncomingValue(CntPhi->getBasicBlockIndex(Preheader)));
  auto *CBack = dyn_cast<BinaryOperator>(CntPhi->getIncomingValue(CntPhi->getBasicBlockIndex(Latch)));
  if (!CInit || !CInit->isZero() || !CBack || CBack->getOpcode() != Instruction::Add ||
      CBack->getOperand(0) != CntPhi ||
      !isa<ConstantInt>(CBack->getOperand(1)) || !cast<ConstantInt>(CBack->getOperand(1))->isOne())
    return false;
  Value *SrcInit = SrcPhi->getIncomingValue(SrcPhi->getBasicBlockIndex(Preheader));
  if (!L.isLoopInvariant(SrcInit)) return false;

  // Match OddBB: load i8 *SrcPhi, and 15, gep SrcPhi + 1.
  LoadInst *OddLd = nullptr; BinaryOperator *OddAnd = nullptr; GetElementPtrInst *OddStep = nullptr;
  for (Instruction &I : *OddBB) {
    if (&I == OddBB->getTerminator() || isa<DbgInfoIntrinsic>(&I)) continue;
    if (auto *Ld = dyn_cast<LoadInst>(&I); Ld && !OddLd && Ld->getPointerOperand() == SrcPhi &&
        Ld->getType()->isIntegerTy(8) && !Ld->isAtomic() && !Ld->isVolatile()) { OddLd = Ld; continue; }
    if (auto *BO = dyn_cast<BinaryOperator>(&I); BO && !OddAnd && BO->getOpcode() == Instruction::And &&
        BO->getOperand(0) == OddLd && isa<ConstantInt>(BO->getOperand(1)) &&
        cast<ConstantInt>(BO->getOperand(1))->getZExtValue() == 15) { OddAnd = BO; continue; }
    if (auto *G = dyn_cast<GetElementPtrInst>(&I); G && !OddStep && G->getPointerOperand() == SrcPhi &&
        G->getNumIndices() == 1 && G->getSourceElementType()->isIntegerTy(8) &&
        isa<ConstantInt>(*G->idx_begin()) && cast<ConstantInt>(*G->idx_begin())->isOne()) { OddStep = G; continue; }
    return false;
  }
  if (!OddLd || !OddAnd || !OddStep) return false;

  // Match EvenBB: load i8 *SrcPhi, lshr 4.
  LoadInst *EvenLd = nullptr; BinaryOperator *EvenShr = nullptr;
  for (Instruction &I : *EvenBB) {
    if (&I == EvenBB->getTerminator() || isa<DbgInfoIntrinsic>(&I)) continue;
    if (auto *Ld = dyn_cast<LoadInst>(&I); Ld && !EvenLd && Ld->getPointerOperand() == SrcPhi &&
        Ld->getType()->isIntegerTy(8) && !Ld->isAtomic() && !Ld->isVolatile()) { EvenLd = Ld; continue; }
    if (auto *BO = dyn_cast<BinaryOperator>(&I); BO && !EvenShr && BO->getOpcode() == Instruction::LShr &&
        BO->getOperand(0) == EvenLd && isa<ConstantInt>(BO->getOperand(1)) &&
        cast<ConstantInt>(BO->getOperand(1))->getZExtValue() == 4) { EvenShr = BO; continue; }
    return false;
  }
  if (!EvenLd || !EvenShr) return false;

  // Match Latch: 2 PHIs (nibble, next SrcPhi), LUT load from AllocaInst, AS1 i32 store to DstBase[CntPhi].
  PHINode *NibPhi = nullptr, *NextSrcPhi = nullptr;
  for (PHINode &P : Latch->phis()) {
    if (P.getNumIncomingValues() != 2) return false;
    int EIdx = P.getBasicBlockIndex(EvenBB), OIdx = P.getBasicBlockIndex(OddBB);
    if (EIdx < 0 || OIdx < 0) return false;
    if (P.getType()->isIntegerTy(8) && P.getIncomingValue(EIdx) == EvenShr &&
        P.getIncomingValue(OIdx) == OddAnd) NibPhi = &P;
    else if (P.getType()->isPointerTy() && P.getIncomingValue(EIdx) == SrcPhi &&
             P.getIncomingValue(OIdx) == OddStep) NextSrcPhi = &P;
    else return false;
  }
  if (!NibPhi || !NextSrcPhi ||
      SrcPhi->getIncomingValue(SrcPhi->getBasicBlockIndex(Latch)) != NextSrcPhi)
    return false;

  LoadInst *LutLd = nullptr; StoreInst *DstSt = nullptr;
  GetElementPtrInst *LutGep = nullptr, *DstGep = nullptr;
  for (Instruction &I : *Latch) {
    if (isa<PHINode>(&I) || isa<DbgInfoIntrinsic>(&I) || &I == Latch->getTerminator()) continue;
    if (auto *St = dyn_cast<StoreInst>(&I)) {
      if (DstSt || St->isAtomic() || St->isVolatile() || !St->getValueOperand()->getType()->isIntegerTy(32))
        return false;
      DstSt = St;
      continue;
    }
    if (auto *Ld = dyn_cast<LoadInst>(&I)) {
      if (Ld->isAtomic() || Ld->isVolatile() || pointerAS(Ld->getPointerOperand()) != 0)
        return false;
      if (L.isLoopInvariant(Ld->getPointerOperand())) continue;
      if (LutLd || !Ld->getType()->isIntegerTy(32))
        return false;
      LutLd = Ld;
      continue;
    }
    if (auto *G = dyn_cast<GetElementPtrInst>(&I)) {
      if (G->getPointerAddressSpace() == 1 && !DstGep && G->getNumIndices() == 1 &&
          *G->idx_begin() == CntPhi && L.isLoopInvariant(G->getPointerOperand()) &&
          DL.getTypeStoreSize(G->getSourceElementType()) == 4) { DstGep = G; continue; }
      if (G->getPointerAddressSpace() == 0 && !LutGep && G->getNumIndices() == 1 &&
          DL.getTypeStoreSize(G->getSourceElementType()) == 4 &&
          isa<AllocaInst>(getUnderlyingObject(G->getPointerOperand()))) { LutGep = G; continue; }
      return false;
    }
  }
  if (!LutLd || !DstSt || !LutGep || !DstGep ||
      LutLd->getPointerOperand() != LutGep ||
      DstSt->getPointerOperand() != DstGep ||
      DstSt->getValueOperand() != LutLd)
    return false;
  // Verify LutGep index is zext(NibPhi).
  auto *LutIdx = dyn_cast<ZExtInst>(*LutGep->idx_begin());
  if (!LutIdx || LutIdx->getOperand(0) != NibPhi) return false;

  auto *LBr = dyn_cast<BranchInst>(Latch->getTerminator());
  if (!LBr || !LBr->isConditional()) return false;
  bool ExitOnTrue = (LBr->getSuccessor(0) == Exit);
  auto *LCmp = dyn_cast<ICmpInst>(LBr->getCondition());
  if (!LCmp || (LCmp->getOperand(0) != CBack && LCmp->getOperand(1) != CBack)) return false;
  Value *Bnd = LCmp->getOperand(LCmp->getOperand(0) == CBack ? 1 : 0);
  bool SignedLess = (LCmp->getPredicate() == ICmpInst::ICMP_SLT && !ExitOnTrue && LCmp->getOperand(0) == CBack);
  bool UnsignedLess = (LCmp->getPredicate() == ICmpInst::ICMP_ULT && !ExitOnTrue && LCmp->getOperand(0) == CBack);
  SmallPtrSet<Instruction *, 8> Vis;
  if (!Bnd || Bnd->getType() != CntPhi->getType() ||
      !isCondHoistableTripExpr(Bnd, L, Vis) || !(SignedLess || UnsignedLess))
    return false;

  for (PHINode &EP : Exit->phis()) {
    if (EP.getNumIncomingValues() != 1 || EP.getIncomingBlock(0) != Latch) return false;
    Value *EV = EP.getIncomingValue(0);
    if (EV == CntPhi) Out.ExitPhis.push_back({&EP, 0});
    else if (EV == CBack) Out.ExitPhis.push_back({&EP, 1});
    else return false;
  }

  Out.L = &L; Out.Header = Header; Out.Preheader = Preheader; Out.Latch = Latch; Out.Exit = Exit;
  Out.OddBB = OddBB; Out.EvenBB = EvenBB;
  Out.CntPhi = CntPhi; Out.CntBack = CBack;
  Out.PosPhi = PosPhi; Out.PosInit = PInit; Out.PosBack = PBack;
  Out.SrcPhi = SrcPhi; Out.SrcInit = SrcInit;
  Out.Bound = Bnd; Out.SignedBound = SignedLess;
  Out.DstBase = DstGep->getPointerOperand();
  Out.LutBase = LutGep->getPointerOperand();
  Out.DstAlign = DstSt->getAlign();
  Out.LutAlign = LutLd->getAlign();
  return true;
}

static void buildNibble4bppReadLoop(Function &F, const Nibble4bppReadLoop &Shape) {
  Module &M = *F.getParent();
  LLVMContext &C = F.getContext();
  Type *I8 = Type::getInt8Ty(C);
  Type *I32 = Type::getInt32Ty(C);
  Type *I64 = Type::getInt64Ty(C);
  PointerType *BackingPtrTy = PointerType::get(C, 2);

  FunctionType *SpanTy = FunctionType::get(I32, {I64, I32, I32}, false);
  FunctionCallee WriteSlice = addWasmImport(
      M, "__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw",
      "page_slice_write_span", SpanTy);
  FunctionCallee ReadSlice = addWasmImport(
      M, "__kwfex_auto_page_slice_read_span", "kwfex_guestva_raw",
      "page_slice_read_span", SpanTy);

  BasicBlock *Preheader = Shape.Preheader;
  BasicBlock *Header = Shape.Header;
  BasicBlock *Exit = Shape.Exit;
  BasicBlock *Check = BasicBlock::Create(C, "nib4.slice.check", &F, Header);
  BasicBlock *FastInit = BasicBlock::Create(C, "nib4.slice.fast.init", &F, Header);
  BasicBlock *FastHdr = BasicBlock::Create(C, "nib4.slice.fast.hdr", &F, Header);
  BasicBlock *FastBody = BasicBlock::Create(C, "nib4.slice.fast.body", &F, Header);

  IRBuilder<> EntryB(&*F.getEntryBlock().getFirstInsertionPt());
  ArrayType *OffArrTy = ArrayType::get(I64, 2);
  AllocaInst *Offsets = EntryB.CreateAlloca(OffArrTy, nullptr, "nib4.slice.offs");
  auto OffPtr = [&](unsigned Idx, IRBuilder<> &B) -> Value * {
    return B.CreateInBoundsGEP(OffArrTy, Offsets,
                               {ConstantInt::get(I32, 0), ConstantInt::get(I32, Idx)});
  };
  auto MarkSliceVA = [&](Value *V) {
    if (auto *I = dyn_cast<Instruction>(V))
      I->setMetadata("kwfex.guestva.page_slice", MDNode::get(C, {}));
  };

  cast<BranchInst>(Preheader->getTerminator())->setSuccessor(0, Check);
  IRBuilder<> CB(Check);
  DenseMap<Value *, Value *> Clones;
  Value *TripBnd = cloneTripExpression(Shape.Bound, *Shape.L, CB, Clones);
  auto *CntTy = cast<IntegerType>(Shape.CntPhi->getType());
  Value *PosOk = Shape.SignedBound
      ? CB.CreateICmpSGT(TripBnd, ConstantInt::get(CntTy, 0))
      : CB.CreateICmpNE(TripBnd, ConstantInt::get(CntTy, 0));
  Value *InCap = CB.CreateICmpULE(TripBnd, ConstantInt::get(CntTy, 16384u));
  Value *Cap32 = CntTy->getBitWidth() == 32 ? TripBnd : CB.CreateTrunc(TripBnd, I32);
  Value *DstReqBytes = CB.CreateMul(Cap32, ConstantInt::get(I32, 4));
  // Starting nibble parity p0 = posInit & 1; bytes read = ((p0 + Cap32 + 1) >> 1).
  Value *P0 = CB.CreateAnd(Shape.PosInit, ConstantInt::get(I32, 1));
  Value *SrcReqBytes = CB.CreateLShr(
      CB.CreateAdd(CB.CreateAdd(P0, Cap32), ConstantInt::get(I32, 1)),
      ConstantInt::get(I32, 1));
  Value *DstVA = CB.CreatePtrToInt(Shape.DstBase, I64, "nib4.dst.va");
  Value *SrcVA = CB.CreatePtrToInt(Shape.SrcInit, I64, "nib4.src.va");
  MarkSliceVA(DstVA);
  MarkSliceVA(SrcVA);
  CB.CreateStore(ConstantInt::get(I64, 0), OffPtr(0, CB));
  CB.CreateStore(ConstantInt::get(I64, 0), OffPtr(1, CB));
  Value *DWB = CB.CreateCall(WriteSlice, {DstVA, DstReqBytes, CB.CreatePtrToInt(OffPtr(0, CB), I32)});
  Value *SRB = CB.CreateCall(ReadSlice, {SrcVA, SrcReqBytes, CB.CreatePtrToInt(OffPtr(1, CB), I32)});
  Value *DstOff = CB.CreateLoad(I64, OffPtr(0, CB));
  Value *SrcOff = CB.CreateLoad(I64, OffPtr(1, CB));
  Value *DCB64 = CB.CreateZExt(DstReqBytes, I64);
  Value *SCB64 = CB.CreateZExt(SrcReqBytes, I64);
  Value *Disj = CB.CreateOr(CB.CreateICmpULE(CB.CreateAdd(DstOff, DCB64), SrcOff),
                            CB.CreateICmpULE(CB.CreateAdd(SrcOff, SCB64), DstOff));
  Value *Ok = CB.CreateAnd(CB.CreateAnd(PosOk, InCap),
                           CB.CreateAnd(CB.CreateAnd(CB.CreateICmpEQ(DWB, DstReqBytes),
                                                     CB.CreateICmpEQ(SRB, SrcReqBytes)),
                                        Disj));
  CB.CreateCondBr(Ok, FastInit, Header);

  IRBuilder<> FIB(FastInit);
  auto *DstRoot = cast<Instruction>(FIB.CreateIntToPtr(DstOff, BackingPtrTy, "nib4.dst.root"));
  DstRoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, {}));
  auto *SrcRoot = cast<Instruction>(FIB.CreateIntToPtr(SrcOff, BackingPtrTy, "nib4.src.root"));
  SrcRoot->setMetadata("kwfex.backing.slice.root", MDNode::get(C, {}));
  Value *CapCnt = CntTy->getBitWidth() == 32 ? static_cast<Value *>(Cap32)
                                             : FIB.CreateZExt(Cap32, CntTy);
  FIB.CreateBr(FastHdr);

  IRBuilder<> FH(FastHdr);
  PHINode *FIdx = FH.CreatePHI(I32, 2, "nib4.fidx");
  FIdx->addIncoming(ConstantInt::get(I32, 0), FastInit);
  FH.CreateCondBr(FH.CreateICmpULT(FIdx, Cap32), FastBody, Exit);

  IRBuilder<> FB(FastBody);
  Value *NibPos = FB.CreateAdd(P0, FIdx);
  Value *ByteIdx = FB.CreateZExt(FB.CreateLShr(NibPos, ConstantInt::get(I32, 1)), I64);
  auto *SrcB = FB.CreateLoad(I8, FB.CreateGEP(I8, SrcRoot, ByteIdx), "nib4.byte");
  SrcB->setAlignment(Align(1));
  Value *IsOdd = FB.CreateICmpNE(FB.CreateAnd(NibPos, ConstantInt::get(I32, 1)),
                                 ConstantInt::get(I32, 0));
  Value *LoNib = FB.CreateAnd(SrcB, ConstantInt::get(I8, 15));
  Value *HiNib = FB.CreateLShr(SrcB, ConstantInt::get(I8, 4));
  Value *Nib = FB.CreateZExt(FB.CreateSelect(IsOdd, LoNib, HiNib), I64);
  auto *Color = FB.CreateLoad(I32, FB.CreateGEP(I32, Shape.LutBase, Nib), "nib4.color");
  Color->setAlignment(Shape.LutAlign);
  auto *DstSt = FB.CreateStore(Color, FB.CreateGEP(I32, DstRoot, FIdx));
  DstSt->setAlignment(Shape.DstAlign);
  FIdx->addIncoming(FB.CreateAdd(FIdx, ConstantInt::get(I32, 1)), FastBody);
  BranchInst *FastBack = FB.CreateBr(FastHdr);
  setLoopVectorization(FastBack, false, true);

  Shape.CntPhi->setIncomingBlock(Shape.CntPhi->getBasicBlockIndex(Preheader), Check);
  Shape.PosPhi->setIncomingBlock(Shape.PosPhi->getBasicBlockIndex(Preheader), Check);
  Shape.SrcPhi->setIncomingBlock(Shape.SrcPhi->getBasicBlockIndex(Preheader), Check);
  for (auto &Pair : Shape.ExitPhis) {
    Value *FV = (Pair.second == 0)
        ? FIB.CreateSub(CapCnt, ConstantInt::get(CntTy, 1))
        : static_cast<Value *>(CapCnt);
    if (auto *Inst = dyn_cast<Instruction>(FV)) Inst->moveBefore(FastInit->getTerminator());
    Pair.first->addIncoming(FV, FastHdr);
  }
}

class GuestVaHoistPageSlicePass : public PassInfoMixin<GuestVaHoistPageSlicePass> {
  bool VectorizableBacking;
  bool PackedByteU32Candidate;
public:
  explicit GuestVaHoistPageSlicePass(bool VectorizableBacking = false,
                                     bool PackedByteU32Candidate = false)
      : VectorizableBacking(VectorizableBacking),
        PackedByteU32Candidate(PackedByteU32Candidate) {}

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MAM) {
    if (M.getDataLayout().getPointerSizeInBits(1) != 64)
      reject(nullptr, "PAGE_SLICE_REQUIRES_64BIT_GUEST_ADDRESS_SPACE");
    uint64_t Hoisted = 0, ReadWrite = 0, Writes = 0, Reductions = 0;
    auto &FAM = MAM.getResult<FunctionAnalysisManagerModuleProxy>(M).getManager();
    for (Function &F : M) {
      if (F.isDeclaration()) continue;
      LoopInfo &LI = FAM.getResult<LoopAnalysis>(F);
      // The SIMD candidate may run loop-vectorize after this pass. Keep every
      // original checked loop scalar; only generated page-slice fast loops
      // below receive vectorize.enable=true.
      SmallVector<Loop *, 16> PolicyWorklist;
      for (Loop *L : LI) PolicyWorklist.push_back(L);
      while (!PolicyWorklist.empty()) {
        Loop *L = PolicyWorklist.pop_back_val();
        if (BasicBlock *Latch = L->getLoopLatch())
          setLoopVectorization(Latch->getTerminator(), false,
                               VectorizableBacking);
        for (Loop *Sub : *L) PolicyWorklist.push_back(Sub);
      }
      PageSliceLoop Shape;
      std::string SkipReason;
      if (matchPageSliceLoop(F, M.getDataLayout(), Shape, SkipReason)) {
        buildPageSliceLoop(F, Shape);
        ++Hoisted;
        if (Shape.ReadWrite) ++ReadWrite;
        else ++Writes;
        continue;
      }

      SmallVector<Loop *, 16> Worklist;
      SmallVector<Loop *, 16> Innermost;
      for (Loop *L : LI) Worklist.push_back(L);
      while (!Worklist.empty()) {
        Loop *L = Worklist.pop_back_val();
        if (L->isInnermost()) Innermost.push_back(L);
        else for (Loop *Sub : *L) Worklist.push_back(Sub);
      }

      SmallVector<NestedPageSliceLoop, 8> MatchedLoops;
      SmallVector<ConditionalPageSliceLoop, 8> MatchedCondLoops;
      SmallVector<WrapSrcPatternLoop, 4> MatchedWrapLoops;
      SmallVector<FixedStrideLoop, 4> MatchedFixedStrideLoops;
      SmallVector<SubByteReadLoop, 4> MatchedSubByteLoops;
      SmallVector<Nibble4bppReadLoop, 4> MatchedNibble4bppLoops;
      for (Loop *L : Innermost) {
        NestedPageSliceLoop Inner;
        std::string InnerReason;
        if (!matchNestedPageSliceLoop(*L, M.getDataLayout(), Inner, InnerReason)) {
          if (VectorizableBacking &&
              InnerReason == "guest_pointer_phi_stride_not_unit_width" &&
              L->getBlocks().size() == 1) {
            if (F.getName() == "kwfex_wine_pattern_rects_32") {
              WrapSrcPatternLoop Wrap;
              std::string WrapReason;
              if (matchWrapSrcPatternLoop(*L, M.getDataLayout(), Wrap, WrapReason)) {
                MatchedWrapLoops.push_back(std::move(Wrap));
                continue;
              }
            }
            FixedStrideLoop FS;
            std::string FSReason;
            if (matchFixedStrideLoop(*L, M.getDataLayout(), FS, FSReason)) {
              MatchedFixedStrideLoops.push_back(std::move(FS));
              continue;
            }
              errs() << "KWFEX_GUESTVA_AUTO_HOIST_SKIP fn=" << F.getName()
                   << " loop=" << L->getHeader()->getName()
                   << " reason=" << InnerReason
                   << " fs_reason=" << (FSReason.empty() ? "unknown" : FSReason) << "\n";
            continue;
          }
          if (VectorizableBacking && InnerReason == "innermost_loop_not_single_block") {
            Nibble4bppReadLoop Nib4;
            if (matchNibble4bppReadLoop(*L, M.getDataLayout(), Nib4)) {
              MatchedNibble4bppLoops.push_back(std::move(Nib4));
              continue;
            }
            ConditionalPageSliceLoop Cond;
            std::string CondReason;
            if (matchConditionalNestedPageSliceLoop(*L, M.getDataLayout(), Cond, CondReason)) {
              MatchedCondLoops.push_back(std::move(Cond));
              continue;
            }
              errs() << "KWFEX_GUESTVA_AUTO_HOIST_SKIP fn=" << F.getName()
                   << " loop=" << L->getHeader()->getName()
                   << " reason=" << InnerReason
                   << " cond_reason=" << (CondReason.empty() ? "unknown" : CondReason) << "\n";
            continue;
          }
          std::string SBReason;
          if (VectorizableBacking &&
              InnerReason == "non-unit-or-unrooted-guest-gep_in_inner_loop" &&
              L->getBlocks().size() == 1) {
            SubByteReadLoop SB;
            if (matchSubByteReadLoop(*L, M.getDataLayout(), SB, SBReason)) {
              MatchedSubByteLoops.push_back(std::move(SB));
              continue;
            }
          }
          errs() << "KWFEX_GUESTVA_AUTO_HOIST_SKIP fn=" << F.getName()
                 << " loop=" << L->getHeader()->getName()
                 << " reason=" << (InnerReason.empty()
                     ? "unsupported_innermost_loop_shape" : InnerReason)
                 << (SBReason.empty() ? "" : " sb_reason=" + SBReason) << "\n";
          continue;
        }
        MatchedLoops.push_back(std::move(Inner));
      }
      for (const FixedStrideLoop &FS : MatchedFixedStrideLoops) {
        buildFixedStrideLoop(F, FS, VectorizableBacking);
        ++Hoisted;
        if (FS.ReadsDst || FS.SrcPhi) ++ReadWrite;
        else ++Writes;
        errs() << "KWFEX_GUESTVA_AUTO_HOIST_FIXED_STRIDE fn=" << F.getName()
               << " loop=" << FS.Header->getName()
               << " stride_bytes=" << FS.StrideBytes
               << " backwards=" << (FS.Backwards ? 1 : 0)
               << " end_off=" << FS.EndOffBytes
               << " cnt_step=" << FS.CounterStep
               << " has_src=" << (FS.SrcPhi ? 1 : 0)
               << " reads_dst=" << (FS.ReadsDst ? 1 : 0)
               << " accesses=" << FS.Accesses.size()
               << " bulk_copy=" << (isPureCopyFixedStride(FS) ? 1 : 0)
               << " checked_fallback=1\n";
      }
      for (const SubByteReadLoop &SB : MatchedSubByteLoops) {
        buildSubByteReadLoop(F, SB);
        ++Hoisted;
        ++ReadWrite;
        errs() << "KWFEX_GUESTVA_AUTO_HOIST_SUBBYTE fn=" << F.getName()
               << " loop=" << SB.Header->getName()
               << " dst_width_bytes=" << SB.DstElemBytes
               << " src_bit_shift=" << SB.BitShift
               << " checked_fallback=1\n";
      }
      for (const Nibble4bppReadLoop &N4 : MatchedNibble4bppLoops) {
        buildNibble4bppReadLoop(F, N4);
        ++Hoisted;
        ++ReadWrite;
        errs() << "KWFEX_GUESTVA_AUTO_HOIST_NIBBLE4 fn=" << F.getName()
               << " loop=" << N4.Header->getName()
               << " dst_width_bytes=4 checked_fallback=1\n";
      }
      for (const WrapSrcPatternLoop &Wrap : MatchedWrapLoops) {
        buildWrapSrcPatternLoop(F, Wrap);
        ++Hoisted;
        ++ReadWrite;
        errs() << "KWFEX_GUESTVA_AUTO_HOIST_WRAP fn=" << F.getName()
               << " loop=" << Wrap.Header->getName()
               << " dst_width_bytes=" << Wrap.Dst.ElementBytes
               << " aux_streams=" << Wrap.Aux.size()
               << " reads_dst=" << (Wrap.ReadsDst ? 1 : 0)
               << " checked_fallback=1\n";
      }
      for (const ConditionalPageSliceLoop &Cond : MatchedCondLoops) {
        buildConditionalNestedPageSliceLoop(F, Cond);
        ++Hoisted;
        ++ReadWrite;
        unsigned RuntimeStepCount = 0;
        for (const CondPtrStepInfo &Info : Cond.PtrSteps)
          RuntimeStepCount += Info.RuntimeSteps.size();
        errs() << "KWFEX_GUESTVA_AUTO_HOIST_CONDITIONAL fn=" << F.getName()
               << " loop=" << Cond.Header->getName()
               << " blocks=" << Cond.BodyBlocks.size()
               << " dst_width_bytes=" << Cond.Dst.ElementBytes
               << " src_width_bytes=" << (Cond.Src.valid() ? Cond.Src.ElementBytes : 0)
               << " mixed_width=" << (Cond.Src.valid() &&
                      Cond.Dst.ElementBytes != Cond.Src.ElementBytes ? 1 : 0)
               << " dst_stores=" << Cond.DstStores.size()
               << " dst_loads=" << Cond.DstLoads.size()
               << " src_loads=" << Cond.SrcLoads.size()
               << " scalar_state_phis=" << Cond.ScalarStatePhis.size()
               << " stepped_ptr=" << (Cond.SteppedPtrMode ? 1 : 0)
               << " runtime_steps=" << RuntimeStepCount
               << " checked_fallback=1\n";
      }
      for (const NestedPageSliceLoop &Inner : MatchedLoops) {
        buildNestedPageSliceLoop(F, Inner, VectorizableBacking,
                                 PackedByteU32Candidate);
        ++Hoisted;
        if (Inner.ReadOnly) ++Reductions;
        else if (Inner.Loads.empty()) ++Writes;
        else ++ReadWrite;
        const bool UsesPackedByteU32Width = PackedByteU32Candidate &&
            hasPackedByteChannelDivisionPattern(Inner);
        errs() << "KWFEX_GUESTVA_AUTO_HOIST_INNER fn=" << F.getName()
               << " loop=" << Inner.Header->getName()
               << " dst_width_bytes=" << Inner.Dst.ElementBytes
               << " src_width_bytes=" << (Inner.Src.valid()
                                                   ? Inner.Src.ElementBytes : 0)
               << " mixed_width=" << (Inner.Src.valid() &&
                      Inner.Dst.ElementBytes != Inner.Src.ElementBytes ? 1 : 0)
               << " read_only=" << (Inner.ReadOnly ? 1 : 0)
               << " reduction_latch="
               << (Inner.ReadOnly ? "bottom_tested_update" : "not_applicable")
               << " vector_width="
               << fastVectorWidth(Inner, VectorizableBacking,
                                  PackedByteU32Candidate)
               << " vector_policy="
               << (UsesPackedByteU32Width ? "wide_u32_byte_channel_vf8_candidate"
                                          : "native_memory_width")
               << " page_chunked=1 checked_fallback=1\n";
      }
      if (MatchedLoops.empty()) {
        bool HasGuestStore = false;
        for (Instruction &I : instructions(F))
          if (auto *Store = dyn_cast<StoreInst>(&I))
            HasGuestStore |= pointerAS(Store->getPointerOperand()) == 1;
        if (HasGuestStore && Innermost.empty())
          errs() << "KWFEX_GUESTVA_AUTO_HOIST_SKIP fn=" << F.getName()
                 << " reason=" << (SkipReason.empty()
                     ? "no_innermost_loop_candidates" : SkipReason) << "\n";
      }
    }
    errs() << "KWFEX_GUESTVA_AUTO_HOIST loops=" << Hoisted
           << " write_loops=" << Writes << " rw_loops=" << ReadWrite
           << " fallback=checked_per_element page_slice=before_inner_loop"
           << " reduction_loops=" << Reductions << "\n";
    if (Hoisted) {
      M.addModuleFlag(Module::Warning, "kwfex.guestva.auto_hoist.loops", Hoisted);
      M.addModuleFlag(Module::Warning, "kwfex.guestva.auto_hoist.write_loops", Writes);
      M.addModuleFlag(Module::Warning, "kwfex.guestva.auto_hoist.rw_loops", ReadWrite);
      // Only the backing-enabled profile can emit kwfex_backing_raw operations.
      if (VectorizableBacking)
        M.addModuleFlag(Module::Warning, "kwfex.guestva.auto_hoist.backing_bulk", 1);
    }
    return PreservedAnalyses::none();
  }
};

// The validated page-slice fast loop operates on backing memory in address
// space 2, while ABI descriptors and channel metadata remain in private
// address space 0. LLVM's generic alias analysis conservatively treats those
// accesses as potentially aliasing, which can block vectorization when an
// invariant descriptor load is cloned into the pixel loop. Move only
// non-volatile, non-atomic, loop-invariant private reads out of generated
// vectorizable loops that contain rooted backing-slice memory operations and
// no other writes or calls. The fast preheader is reached only after a
// non-empty page slice has passed its permission/alias checks.
class GuestVaHoistPrivateInvariantLoadsPass
    : public PassInfoMixin<GuestVaHoistPrivateInvariantLoadsPass> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MAM) {
    auto &FAM = MAM.getResult<FunctionAnalysisManagerModuleProxy>(M).getManager();
    uint64_t HoistedLoads = 0;
    uint64_t HoistedLoops = 0;
    for (Function &F : M) {
      if (F.isDeclaration()) continue;
      LoopInfo &LI = FAM.getResult<LoopAnalysis>(F);
      SmallVector<Loop *, 16> Worklist;
      for (Loop *L : LI) Worklist.push_back(L);
      while (!Worklist.empty()) {
        Loop *L = Worklist.pop_back_val();
        for (Loop *Sub : *L) Worklist.push_back(Sub);
        BasicBlock *Preheader = L->getLoopPreheader();
        if (!Preheader || !isLoopVectorizationEnabled(*L)) continue;

        bool HasRootedBackingMemory = false;
        bool SafeToHoist = true;
        SmallVector<LoadInst *, 8> PrivateLoads;
        for (BasicBlock *BB : L->blocks()) {
          for (Instruction &I : *BB) {
            if (auto *Load = dyn_cast<LoadInst>(&I)) {
              const unsigned AS = pointerAS(Load->getPointerOperand());
              if (AS == 0) {
                if (Load->isAtomic() || Load->isVolatile() ||
                    !L->isLoopInvariant(Load->getPointerOperand())) {
                  SafeToHoist = false;
                  break;
                }
                PrivateLoads.push_back(Load);
                continue;
              }
              if (AS == 2 && !Load->isAtomic() && !Load->isVolatile() &&
                  isBackingSlicePointer(Load->getPointerOperand())) {
                HasRootedBackingMemory = true;
                continue;
              }
              SafeToHoist = false;
              break;
            }
            if (auto *Store = dyn_cast<StoreInst>(&I)) {
              if (pointerAS(Store->getPointerOperand()) == 2 &&
                  !Store->isAtomic() && !Store->isVolatile() &&
                  isBackingSlicePointer(Store->getPointerOperand())) {
                HasRootedBackingMemory = true;
                continue;
              }
              SafeToHoist = false;
              break;
            }
            if (isa<CallBase>(&I) || isa<AtomicRMWInst>(&I) ||
                isa<AtomicCmpXchgInst>(&I) || isa<FenceInst>(&I) ||
                I.mayWriteToMemory()) {
              SafeToHoist = false;
              break;
            }
          }
          if (!SafeToHoist) break;
        }
        if (!SafeToHoist || !HasRootedBackingMemory || PrivateLoads.empty())
          continue;

        Instruction *InsertBefore = Preheader->getTerminator();
        for (LoadInst *Load : PrivateLoads) {
          Load->moveBefore(InsertBefore->getIterator());
          ++HoistedLoads;
        }
        ++HoistedLoops;
        errs() << "KWFEX_GUESTVA_PRIVATE_INVARIANT_LOADS_HOISTED fn="
               << F.getName() << " loop=" << L->getHeader()->getName()
               << " loads=" << PrivateLoads.size()
               << " address_spaces=private0,backing2\n";
      }
    }
    errs() << "KWFEX_GUESTVA_PRIVATE_INVARIANT_LOADS_SUMMARY loops="
           << HoistedLoops << " loads=" << HoistedLoads << "\n";
    return HoistedLoads ? PreservedAnalyses::none() : PreservedAnalyses::all();
  }
};

// Expand the optional generic wide-copy guard after the input provenance scan.
// The two permissions are checked separately because memmove may overlap.
// A wide access is safe only when the entire span is contiguous and physical
// overlap agrees with the direction chosen from the original guest pointers.
// Return 0 for checked bytes, 1 for checked wide accesses, or 2 after a
// validated backing copy in the backing-enabled profile.
void defineGuestWideCopyGuard(Module &M) {
  GlobalValue *Named = M.getNamedValue("__kwfex_guestva_try_copy_wide");
  if (!Named) return;
  Function *F = dyn_cast<Function>(Named);
  auto ValidValueAttrs = [](AttributeSet Attrs, bool IsLength = false) {
    for (Attribute A : Attrs) {
      // LLVM can infer a range for a sign-extended Wine row length. This
      // constrains only the caller's i64 value, never the guest pointers.
      if (IsLength && A.hasAttribute(Attribute::Range)) continue;
      if (!A.isEnumAttribute() || A.getKindAsEnum() != Attribute::NoUndef)
        return false;
    }
    return true;
  };
  if (!F || !F->isDeclaration() || !F->hasExternalLinkage() ||
      !F->hasDefaultVisibility() || F->getAddressSpace() != 0 ||
      F->getDLLStorageClass() != GlobalValue::DefaultStorageClass ||
      F->getCallingConv() != CallingConv::C || F->isVarArg() || F->arg_size() != 3 ||
      !F->getReturnType()->isIntegerTy(32) || pointerAS(F->getArg(0)) != 1 ||
      pointerAS(F->getArg(1)) != 1 || !F->getArg(2)->getType()->isIntegerTy(64) ||
      F->hasFnAttribute("wasm-import-module") || F->hasFnAttribute("wasm-import-name") ||
      F->getMemoryEffects() != MemoryEffects::unknown() ||
      F->hasFnAttribute(Attribute::Speculatable) || F->hasFnAttribute(Attribute::NoReturn) ||
      F->hasFnAttribute(Attribute::ReturnsTwice) ||
      !ValidValueAttrs(F->getAttributes().getRetAttrs()))
    reject(nullptr, "INVALID_GUEST_WIDE_COPY_GUARD_SIGNATURE");
  for (unsigned I = 0; I < F->arg_size(); ++I)
    if (!ValidValueAttrs(F->getAttributes().getParamAttrs(I)))
      reject(nullptr, "INVALID_GUEST_WIDE_COPY_GUARD_ARGUMENT_ATTRIBUTES");
  for (const Use &U : F->uses()) {
    auto *Call = dyn_cast<CallInst>(U.getUser());
    if (!Call || !Call->isCallee(&U) || Call->getFunctionType() != F->getFunctionType() ||
        Call->getCallingConv() != CallingConv::C || Call->isMustTailCall() ||
        Call->hasOperandBundles() || Call->getMemoryEffects() != MemoryEffects::unknown() ||
        Call->hasFnAttr(Attribute::Speculatable) || Call->hasFnAttr(Attribute::NoReturn) ||
        Call->hasFnAttr(Attribute::ReturnsTwice) ||
        !ValidValueAttrs(Call->getAttributes().getRetAttrs()))
      reject(Call, "INVALID_GUEST_WIDE_COPY_GUARD_USE");
    for (unsigned I = 0; I < Call->arg_size(); ++I)
      if (!ValidValueAttrs(Call->getAttributes().getParamAttrs(I), I == 2))
        reject(Call, "INVALID_GUEST_WIDE_COPY_GUARD_ARGUMENT_ATTRIBUTES");
  }
  if (F->use_empty()) {
    F->eraseFromParent();
    return;
  }

  LLVMContext &C = M.getContext();
  Type *I32 = Type::getInt32Ty(C), *I64 = Type::getInt64Ty(C), *Void = Type::getVoidTy(C);
  FunctionType *SliceTy = FunctionType::get(I32, {I64, I32, I32}, false);
  auto CheckImportSymbol = [&](StringRef Name, StringRef ModuleName, StringRef Import,
                               FunctionType *ExpectedTy) {
    GlobalValue *V = M.getNamedValue(Name);
    if (!V) return;
    auto *Decl = dyn_cast<Function>(V);
    if (!Decl || !Decl->isDeclaration() || !Decl->hasExternalLinkage() ||
        !Decl->hasDefaultVisibility() || Decl->getAddressSpace() != 0 ||
        Decl->getDLLStorageClass() != GlobalValue::DefaultStorageClass ||
        Decl->getFunctionType() != ExpectedTy || Decl->getCallingConv() != CallingConv::C ||
        Decl->getMemoryEffects() != MemoryEffects::unknown() ||
        Decl->hasFnAttribute(Attribute::Speculatable) || Decl->hasFnAttribute(Attribute::NoReturn) ||
        Decl->hasFnAttribute(Attribute::ReturnsTwice) ||
        !ValidValueAttrs(Decl->getAttributes().getRetAttrs()) ||
        !Decl->hasFnAttribute("wasm-import-module") || !Decl->hasFnAttribute("wasm-import-name") ||
        Decl->getFnAttribute("wasm-import-module").getValueAsString() != ModuleName ||
        Decl->getFnAttribute("wasm-import-name").getValueAsString() != Import)
      reject(nullptr, "INVALID_GUEST_WIDE_COPY_SLICE_IMPORT");
    for (unsigned I = 0; I < Decl->arg_size(); ++I)
      if (!ValidValueAttrs(Decl->getAttributes().getParamAttrs(I)))
        reject(nullptr, "INVALID_GUEST_WIDE_COPY_SLICE_IMPORT_ATTRIBUTES");
  };
  CheckImportSymbol("__kwfex_auto_page_slice_read_span", "kwfex_guestva_raw",
                    "page_slice_read_span", SliceTy);
  CheckImportSymbol("__kwfex_auto_page_slice_write_span", "kwfex_guestva_raw",
                    "page_slice_write_span", SliceTy);
  Function *Read = M.getFunction("__kwfex_auto_page_slice_read_span");
  Function *Write = M.getFunction("__kwfex_auto_page_slice_write_span");
  F->setLinkage(GlobalValue::InternalLinkage);
  F->setDSOLocal(true);
  F->setAttributes(AttributeList());
  BasicBlock *Entry = BasicBlock::Create(C, "entry", F);
  // Checked scalar builds do not provide the page-slice ABI. The guard
  // must never add imports or grant a wide access in those builds.
  if (!Read || !Write) {
    IRBuilder<>(Entry).CreateRet(ConstantInt::get(I32, 0));
    return;
  }
  Metadata *BulkFlag = M.getModuleFlag("kwfex.guestva.auto_hoist.backing_bulk");
  auto *BulkValue = BulkFlag ? mdconst::dyn_extract<ConstantInt>(BulkFlag) : nullptr;
  if (BulkFlag && (!BulkValue || !BulkValue->isOne()))
    reject(nullptr, "INVALID_GUEST_BACKING_BULK_PROFILE");
  FunctionCallee Copy;
  if (BulkValue) {
    FunctionType *CopyTy = FunctionType::get(Void, {I64, I64, I32}, false);
    CheckImportSymbol("__kwfex_backing_raw_copy_b2b", "kwfex_backing_raw", "copy_b2b", CopyTy);
    Copy = addWasmImport(M, "__kwfex_backing_raw_copy_b2b",
                         "kwfex_backing_raw", "copy_b2b", CopyTy);
  }
  BasicBlock *ReadCheck = BasicBlock::Create(C, "read.check", F);
  BasicBlock *WriteCheck = BasicBlock::Create(C, "write.check", F);
  BasicBlock *OrderCheck = BasicBlock::Create(C, "order.check", F);
  BasicBlock *Miss = BasicBlock::Create(C, "fallback", F);
  IRBuilder<> B(Entry);
  Value *Dst = F->getArg(0), *Src = F->getArg(1), *Len = F->getArg(2);
  Value *DstSlot = B.CreateAlloca(I64, nullptr, "dst.backing");
  Value *SrcSlot = B.CreateAlloca(I64, nullptr, "src.backing");
  Value *InRange = B.CreateAnd(B.CreateICmpUGE(Len, ConstantInt::get(I64, 16)),
      B.CreateICmpULE(Len, ConstantInt::get(I64, 32768)));
  B.CreateCondBr(InRange, ReadCheck, Miss);
  B.SetInsertPoint(ReadCheck);
  // These conversions are generated only after the input has passed the
  // provenance scan. All data accesses still use normal checked GuestVA ops.
  Value *DstVA = B.CreatePtrToInt(Dst, I64, "dst.va");
  Value *SrcVA = B.CreatePtrToInt(Src, I64, "src.va");
  Value *N = B.CreateTrunc(Len, I32, "length");
  Value *DstOut = B.CreatePtrToInt(DstSlot, I32, "dst.out");
  Value *SrcOut = B.CreatePtrToInt(SrcSlot, I32, "src.out");
  B.CreateCondBr(B.CreateICmpEQ(B.CreateCall(Read, {SrcVA, N, SrcOut}), N), WriteCheck, Miss);
  B.SetInsertPoint(WriteCheck);
  // Only the synchronous UP binding guarantees stable translations until
  // return. Its write probe can fill the TLB, but a COW fault must unwind
  // the request before Linux changes the mapping. Other bindings recheck.
  const char *Profile = std::getenv("KWFEX_GUESTVA_PROBE_PROFILE");
  const bool Stable = BulkValue && Profile && StringRef(Profile) == "up-fault-unwind";
  BasicBlock *AfterWrite = Stable ? OrderCheck : BasicBlock::Create(C, "read.again", F);
  B.CreateCondBr(B.CreateICmpEQ(B.CreateCall(Write, {DstVA, N, DstOut}), N), AfterWrite, Miss);
  if (!Stable) {
    B.SetInsertPoint(AfterWrite);
    B.CreateCondBr(B.CreateICmpEQ(B.CreateCall(Read, {SrcVA, N, SrcOut}), N), OrderCheck, Miss);
  }
  B.SetInsertPoint(OrderCheck);
  Value *D = B.CreateLoad(I64, DstSlot), *S = B.CreateLoad(I64, SrcSlot);
  Value *Forward = B.CreateICmpULT(DstVA, SrcVA);
  Value *DstAfter = B.CreateICmpUGT(D, S), *SrcAfter = B.CreateICmpUGT(S, D);
  Value *Distance = B.CreateSelect(DstAfter, B.CreateSub(D, S), B.CreateSub(S, D));
  Value *WrongOrder = B.CreateSelect(Forward, DstAfter, SrcAfter);
  Value *Unsafe = B.CreateAnd(WrongOrder, B.CreateICmpULT(Distance, Len));
  if (BulkValue) {
    BasicBlock *CopyBlock = BasicBlock::Create(C, "copy.backing", F);
    B.CreateCondBr(Unsafe, Miss, CopyBlock);
    B.SetInsertPoint(CopyBlock);
    // The span helpers authorized every byte and proved both offsets contiguous.
    // copy_b2b is memory.copy, so matching overlap direction is sufficient.
    B.CreateCall(Copy, {D, S, N});
    B.CreateRet(ConstantInt::get(I32, 2));
  } else {
    B.CreateRet(B.CreateZExt(B.CreateNot(Unsafe), I32));
  }
  B.SetInsertPoint(Miss);
  B.CreateRet(ConstantInt::get(I32, 0));
}

class GuestVaFrontendPass : public PassInfoMixin<GuestVaFrontendPass> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    const DataLayout &DL = M.getDataLayout();
    const bool HasGuestAddressSpace1 = moduleUsesGuestAddressSpace1(M);
    if (HasGuestAddressSpace1 && DL.getPointerSizeInBits(1) != 64)
      reject(nullptr, "GUEST_ADDRESS_SPACE_1_MUST_HAVE_64BIT_POINTERS");

    std::vector<FunctionStats> Stats;
    SmallVector<AccessRewrite, 32> Rewrites;
    SmallVector<BulkRewrite, 8> BulkRewrites;
    SmallVector<AtomicRewrite, 32> AtomicRewrites;
    for (Function &F : M) {
      if (F.isDeclaration()) continue;
      FunctionStats FS;
      FS.Name = F.getName().str();
      for (Argument &A : F.args()) {
        if (pointerAS(&A) > 1)
          reject(nullptr, "UNSUPPORTED_POINTER_ADDRESS_SPACE_IN_FUNCTION_ARGUMENT");
        if (pointerAS(&A) == 1) {
          if (DL.getPointerSizeInBits(1) != 64)
            reject(nullptr, "GUEST_ADDRESS_SPACE_1_MUST_HAVE_64BIT_POINTERS");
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
          if (pointerAS(ASC) == 2 && !isBackingSlicePointer(ASC))
            reject(ASC, "UNROOTED_BACKING_SLICE_ADDRESS_SPACE_CAST");
        }
        if (auto *I2P = dyn_cast<IntToPtrInst>(&I)) {
          if (pointerAS(I2P) == 1)
            reject(I2P, "UNROOTED_INTEGER_TO_GUEST_POINTER");
          if (pointerAS(I2P) == 2) {
            if (DL.getPointerSizeInBits(2) != 64)
              reject(I2P, "BACKING_SLICE_POINTER_WIDTH_MUST_BE_64");
            if (!isBackingSlicePointer(I2P))
              reject(I2P, "UNROOTED_INTEGER_TO_BACKING_SLICE_POINTER");
          }
        }
        if (auto *P2I = dyn_cast<PtrToIntInst>(&I)) {
          if (pointerAS(P2I->getPointerOperand()) == 1 &&
              !P2I->getMetadata("kwfex.guestva.page_slice"))
            reject(P2I, "GUEST_POINTER_INTEGER_CAST_LOSES_PROVENANCE");
          if (pointerAS(P2I->getPointerOperand()) == 2 &&
              DL.getPointerSizeInBits(2) != 64)
            reject(P2I, "BACKING_SLICE_POINTER_WIDTH_MUST_BE_64");
          if (pointerAS(P2I->getPointerOperand()) == 2 &&
              !isBackingSlicePointer(P2I->getPointerOperand()))
            reject(P2I, "UNROOTED_BACKING_SLICE_INTEGER_CAST");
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
          else if (GEP->getPointerAddressSpace() == 2 &&
                   !isBackingSlicePointer(GEP))
            reject(GEP, "UNROOTED_BACKING_SLICE_GEP");
          else if (GEP->getPointerAddressSpace() > 2)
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
          else if (pointerAS(P) == 2 && !isBackingSlicePointer(P))
            reject(P, "UNROOTED_BACKING_SLICE_PHI");
          else if (pointerAS(P) > 2) reject(P, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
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
          else if (pointerAS(S) == 2 && !isBackingSlicePointer(S))
            reject(S, "UNROOTED_BACKING_SLICE_SELECT");
          else if (pointerAS(S) > 2) reject(S, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
        }
        if (auto *BC = dyn_cast<BitCastInst>(&I)) {
          if (pointerAS(BC) == 1) {
            ++FS.GuestCasts;
            FS.Flow.push_back("{\"function\":\"" + jsonEscape(FS.Name) +
                              "\",\"kind\":\"guest_same_space_cast\",\"address_space\":1,\"pointer_bits\":64}");
          }
          else if (pointerAS(BC) == 2 && !isBackingSlicePointer(BC))
            reject(BC, "UNROOTED_BACKING_SLICE_BITCAST");
          else if (pointerAS(BC) > 2) reject(BC, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
        }
        if (auto *CB = dyn_cast<CallBase>(&I)) {
          if (pointerAS(CB) > 1)
            reject(CB, "UNSUPPORTED_POINTER_ADDRESS_SPACE_CALL_RESULT");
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
            else if (pointerAS(Arg) > 2 ||
                     (pointerAS(Arg) == 2 && !isa<MemIntrinsic>(CB)))
              reject(CB, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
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
          if (AS > 2) reject(LI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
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
          } else if (AS == 1) {
            if (LI->isAtomic()) {
              if (LI->isVolatile())
                reject(LI, "UNSUPPORTED_GUEST_VOLATILE_ATOMIC_LOAD");
              const unsigned Bits = guestAtomicBits(LI->getType(), LI);
              AtomicRewrites.push_back(
                  {LI, guestAtomicImportName("load", Bits), LI->getType()});
            } else {
              if (LI->isVolatile())
                reject(LI, "UNSUPPORTED_GUEST_VOLATILE_LOAD");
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
          } else {
            if (!isBackingSlicePointer(LI->getPointerOperand()))
              reject(LI, "UNROOTED_BACKING_SLICE_LOAD");
            if (LI->isAtomic() || LI->isVolatile())
              reject(LI, "UNSUPPORTED_BACKING_ATOMIC_OR_VOLATILE_LOAD");
            const unsigned Bits = guestValueBits(LI->getType(), DL, LI, true);
            const bool IsV64Vector = LI->getType()->isVectorTy() && Bits == 64;
            const bool IsWideVector = LI->getType()->isVectorTy() && Bits > 128;
            const std::string Stub = IsV64Vector
                ? "__kwfex_backing_raw_load_v64"
                : (IsWideVector ? "__kwfex_backing_raw_load_v128"
                                : rawBackingLoadName(Bits));
            if (Stub.empty()) reject(LI, "UNSUPPORTED_BACKING_LOAD_WIDTH");
            Rewrites.push_back({LI, true, Stub, true});
            ++FS.BackingLoads;
            if (LI->getType()->isVectorTy() && Bits >= 128)
              FS.BackingV128Loads += Bits / 128;
            if (IsV64Vector) ++FS.BackingV64VectorLoads;
          }
        } else if (auto *SI = dyn_cast<StoreInst>(&I)) {
          const unsigned AS = pointerAS(SI->getPointerOperand());
          if (AS > 2) reject(SI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
          if (AS == 0) {
            ++FS.PrivateStores;
          } else if (AS == 1) {
            if (SI->isAtomic()) {
              if (SI->isVolatile())
                reject(SI, "UNSUPPORTED_GUEST_VOLATILE_ATOMIC_STORE");
              const unsigned Bits = guestAtomicBits(SI->getValueOperand()->getType(), SI);
              AtomicRewrites.push_back(
                  {SI, guestAtomicImportName("store", Bits), SI->getValueOperand()->getType()});
            } else {
              if (SI->isVolatile())
                reject(SI, "UNSUPPORTED_GUEST_VOLATILE_STORE");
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
          } else {
            if (!isBackingSlicePointer(SI->getPointerOperand()))
              reject(SI, "UNROOTED_BACKING_SLICE_STORE");
            if (SI->isAtomic() || SI->isVolatile())
              reject(SI, "UNSUPPORTED_BACKING_ATOMIC_OR_VOLATILE_STORE");
            const unsigned Bits = guestValueBits(SI->getValueOperand()->getType(), DL,
                                                 SI, true);
            const bool IsV64Vector = SI->getValueOperand()->getType()->isVectorTy() &&
                                     Bits == 64;
            const bool IsWideVector = SI->getValueOperand()->getType()->isVectorTy() &&
                                      Bits > 128;
            const std::string Stub = IsV64Vector
                ? "__kwfex_backing_raw_store_v64"
                : (IsWideVector ? "__kwfex_backing_raw_store_v128"
                                : rawBackingStoreName(Bits));
            if (Stub.empty()) reject(SI, "UNSUPPORTED_BACKING_STORE_WIDTH");
            Rewrites.push_back({SI, false, Stub, true});
            ++FS.BackingStores;
            if (SI->getValueOperand()->getType()->isVectorTy() && Bits >= 128)
              FS.BackingV128Stores += Bits / 128;
            if (IsV64Vector) ++FS.BackingV64VectorStores;
          }
        } else if (auto *RMW = dyn_cast<AtomicRMWInst>(&I)) {
          const unsigned AS = pointerAS(RMW->getPointerOperand());
          if (AS == 1) {
            if (RMW->isVolatile())
              reject(RMW, "UNSUPPORTED_GUEST_VOLATILE_ATOMIC_RMW");
            const unsigned Bits = guestAtomicBits(RMW->getValOperand()->getType(), RMW);
            StringRef Operation = guestAtomicRmwOperation(RMW->getOperation());
            if (Operation.empty())
              reject(RMW, "UNSUPPORTED_GUEST_ATOMIC_RMW_OPERATION");
            AtomicRewrites.push_back(
                {RMW, guestAtomicImportName(Operation, Bits), RMW->getValOperand()->getType()});
          } else if (AS == 2) {
            reject(RMW, "UNSUPPORTED_BACKING_ATOMIC_RMW");
          } else if (AS > 2) {
            reject(RMW, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
          }
        } else if (auto *CX = dyn_cast<AtomicCmpXchgInst>(&I)) {
          const unsigned AS = pointerAS(CX->getPointerOperand());
          if (AS == 1) {
            if (CX->isVolatile())
              reject(CX, "UNSUPPORTED_GUEST_VOLATILE_ATOMIC_CMPXCHG");
            const unsigned Bits = guestAtomicBits(CX->getCompareOperand()->getType(), CX);
            AtomicRewrites.push_back(
                {CX, guestAtomicImportName("cmpxchg", Bits), CX->getCompareOperand()->getType()});
          } else if (AS == 2) {
            reject(CX, "UNSUPPORTED_BACKING_CMPXCHG");
          } else if (AS > 2) {
            reject(CX, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
          }
        } else if (isa<FenceInst>(&I)) {
          reject(&I, "UNSUPPORTED_GUEST_ATOMIC_FENCE");
        } else if (auto *MI = dyn_cast<MemIntrinsic>(&I)) {
          const unsigned DestAS = pointerAS(MI->getRawDest());
          if (DestAS > 2)
            reject(MI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
          if (DestAS == 1 || DestAS == 2) {
            if (MI->isVolatile())
              reject(MI, DestAS == 2 ? "UNSUPPORTED_BACKING_VOLATILE_BULK_MEMORY"
                                    : "UNSUPPORTED_GUEST_VOLATILE_BULK_MEMORY");
            if (DestAS == 2 && !isBackingSlicePointer(MI->getRawDest()))
              reject(MI, "UNROOTED_BACKING_SLICE_BULK_DESTINATION");
            if (auto *MT = dyn_cast<MemTransferInst>(MI)) {
              const unsigned SourceAS = pointerAS(MT->getRawSource());
              if (SourceAS > 2)
                reject(MI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
              if (SourceAS != DestAS)
                reject(MI, "UNSUPPORTED_GUEST_BULK_CROSS_MEMORY");
              if (DestAS == 2 && !isBackingSlicePointer(MT->getRawSource()))
                reject(MI, "UNROOTED_BACKING_SLICE_BULK_SOURCE");
              if (DestAS == 2) {
                BulkRewrites.push_back({MI, "__kwfex_backing_raw_copy_b2b", false, true});
                ++FS.BackingBulkCopies;
              } else {
                BulkRewrites.push_back({MI, "__kwfex_gva_raw_memcpy_gg", false});
                ++FS.GuestBulkCopies;
              }
            } else if (isa<MemSetInst>(MI)) {
              if (DestAS == 2) {
                BulkRewrites.push_back({MI, "__kwfex_backing_raw_fill_b", true, true});
                ++FS.BackingBulkFills;
              } else {
                BulkRewrites.push_back({MI, "__kwfex_gva_raw_memset_g", true});
                ++FS.GuestBulkFills;
              }
            } else {
              reject(MI, "UNSUPPORTED_GUEST_BULK_INTRINSIC");
            }
          } else if (auto *MT = dyn_cast<MemTransferInst>(MI)) {
            if (pointerAS(MT->getRawSource()) > 2)
              reject(MI, "UNSUPPORTED_POINTER_ADDRESS_SPACE");
            if (pointerAS(MT->getRawSource()) == 1 ||
                pointerAS(MT->getRawSource()) == 2)
              reject(MI, "UNSUPPORTED_GUEST_BULK_CROSS_MEMORY");
          }
        }
      }
      Stats.push_back(std::move(FS));
    }

    defineGuestWideCopyGuard(M);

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
          const bool Low64BackingVector =
              R.Backing && R.Stub == "__kwfex_backing_raw_load_v64";
          const unsigned VectorBits = guestValueBits(ResultTy, DL, LI, R.Backing);
          const bool WideBackingVector = R.Backing && VectorBits > 128;
          // One backing import has one LLVM function type. Different lane
          // types all use the same Wasm v128 ABI, but declaring the same
          // symbol with each lane type makes the Wasm backend introduce
          // forwarding functions. Use a canonical type and bitcast at the
          // boundary so the emitter can lower each load at its call site.
          Type *RawVectorTy = R.Backing
                                  ? FixedVectorType::get(I64, 2)
                                  : ResultTy;
          FixedVectorType *WideVectorTy = nullptr;
          if (Low64BackingVector) {
            auto *NarrowVectorTy = cast<FixedVectorType>(ResultTy);
            const unsigned LaneBits = static_cast<unsigned>(
                NarrowVectorTy->getElementType()->getPrimitiveSizeInBits().getFixedValue());
            if (LaneBits == 0 || 128 % LaneBits != 0 ||
                NarrowVectorTy->getNumElements() * LaneBits != 64)
              reject(LI, "INVALID_BACKING_V64_VECTOR_SHAPE");
            WideVectorTy = FixedVectorType::get(
                NarrowVectorTy->getElementType(), 128 / LaneBits);
            RawVectorTy = FixedVectorType::get(I64, 2);
          }
          FunctionType *FT = FunctionType::get(RawVectorTy, {I64}, false);
          FunctionCallee Stub;
          if (R.Backing) {
            StringRef ImportName = backingImportName(R.Stub);
            if (ImportName.empty()) reject(LI, "INVALID_BACKING_RAW_IMPORT_NAME");
            Stub = addWasmImport(M, R.Stub, "kwfex_backing_raw", ImportName, FT);
          } else {
            Stub = M.getOrInsertFunction(R.Stub, FT);
          }
          Value *VA = B.CreatePtrToInt(LI->getPointerOperand(), I64, "kwfex.gva.addr");
          Value *Raw = nullptr;
          if (WideBackingVector) {
            auto *WideTy = cast<FixedVectorType>(ResultTy);
            const TypeSize LaneBitsSize =
                WideTy->getElementType()->getPrimitiveSizeInBits();
            if (LaneBitsSize.isScalable() || LaneBitsSize.getFixedValue() == 0 ||
                128 % LaneBitsSize.getFixedValue() != 0 || VectorBits % 128 != 0)
              reject(LI, "INVALID_BACKING_WIDE_VECTOR_SHAPE");
            const unsigned ChunkLanes = static_cast<unsigned>(
                128 / LaneBitsSize.getFixedValue());
            if (WideTy->getNumElements() % ChunkLanes != 0)
              reject(LI, "INVALID_BACKING_WIDE_VECTOR_SHAPE");
            const unsigned ChunkCount = WideTy->getNumElements() / ChunkLanes;
            auto *ChunkTy = FixedVectorType::get(WideTy->getElementType(), ChunkLanes);
            for (unsigned ChunkIndex = 0; ChunkIndex < ChunkCount; ++ChunkIndex) {
              Value *ChunkVA = VA;
              if (ChunkIndex != 0) {
                const uint64_t ByteOffset = static_cast<uint64_t>(ChunkIndex) * 16;
                ChunkVA = B.CreateAdd(
                    VA, ConstantInt::get(I64, ByteOffset),
                    "kwfex.backing.load.v128.chunk.addr");
              }
              Value *RawChunk = B.CreateCall(
                  Stub, {ChunkVA}, "kwfex.backing.load.v128.chunk.bits");
              Value *TypedChunk = B.CreateBitCast(
                  RawChunk, ChunkTy, "kwfex.backing.load.v128.chunk");
              if (!Raw) {
                Raw = TypedChunk;
                continue;
              }
              auto *CombinedTy = cast<FixedVectorType>(Raw->getType());
              SmallVector<int, 16> Mask;
              for (unsigned Lane = 0; Lane < CombinedTy->getNumElements(); ++Lane)
                Mask.push_back(static_cast<int>(Lane));
              for (unsigned Lane = 0; Lane < ChunkLanes; ++Lane)
                Mask.push_back(static_cast<int>(CombinedTy->getNumElements() + Lane));
              Raw = B.CreateShuffleVector(
                  Raw, TypedChunk, Mask, "kwfex.backing.load.v128.join");
            }
          } else {
            Raw = B.CreateCall(Stub, {VA}, "kwfex.gva.raw.load.v128");
            if (R.Backing && !Low64BackingVector && Raw->getType() != ResultTy)
              Raw = B.CreateBitCast(Raw, ResultTy,
                                    "kwfex.backing.load.v128.bits");
          }
          if (Low64BackingVector) {
            Value *Wide = B.CreateBitCast(Raw, WideVectorTy,
                                          "kwfex.backing.load.v64.wide");
            SmallVector<int, 8> Mask;
            auto *NarrowVectorTy = cast<FixedVectorType>(ResultTy);
            for (unsigned Lane = 0; Lane < NarrowVectorTy->getNumElements(); ++Lane)
              Mask.push_back(static_cast<int>(Lane));
            Raw = B.CreateShuffleVector(Wide, PoisonValue::get(WideVectorTy),
                                        Mask, "kwfex.backing.load.v64.low");
          }
          LI->replaceAllUsesWith(Raw);
          LI->eraseFromParent();
          continue;
        }
        const bool Is64 = R.Stub.find("_u64") != std::string::npos;
        FunctionType *FT = FunctionType::get(Is64 ? I64 : I32,
                                             {I64}, false);
        FunctionCallee Stub;
        if (R.Backing) {
          StringRef ImportName = backingImportName(R.Stub);
          if (ImportName.empty()) reject(LI, "INVALID_BACKING_RAW_IMPORT_NAME");
          Stub = addWasmImport(M, R.Stub, "kwfex_backing_raw", ImportName, FT);
        } else {
          Stub = M.getOrInsertFunction(R.Stub, FT);
        }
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
          const unsigned VectorBits = guestValueBits(StoreTy, DL, SI, R.Backing);
          const bool WideBackingVector = R.Backing && VectorBits > 128;
          if (WideBackingVector) {
            auto *WideTy = cast<FixedVectorType>(StoreTy);
            const TypeSize LaneBitsSize =
                WideTy->getElementType()->getPrimitiveSizeInBits();
            if (LaneBitsSize.isScalable() || LaneBitsSize.getFixedValue() == 0 ||
                128 % LaneBitsSize.getFixedValue() != 0 || VectorBits % 128 != 0)
              reject(SI, "INVALID_BACKING_WIDE_VECTOR_SHAPE");
            const unsigned ChunkLanes = static_cast<unsigned>(
                128 / LaneBitsSize.getFixedValue());
            if (WideTy->getNumElements() % ChunkLanes != 0)
              reject(SI, "INVALID_BACKING_WIDE_VECTOR_SHAPE");
            const unsigned ChunkCount = WideTy->getNumElements() / ChunkLanes;
            auto *ChunkTy = FixedVectorType::get(WideTy->getElementType(), ChunkLanes);
            auto *RawVectorTy = FixedVectorType::get(I64, 2);
            FunctionType *FT = FunctionType::get(
                Type::getVoidTy(C), {I64, RawVectorTy}, false);
            StringRef ImportName = backingImportName(R.Stub);
            if (ImportName.empty()) reject(SI, "INVALID_BACKING_RAW_IMPORT_NAME");
            FunctionCallee Stub = addWasmImport(
                M, R.Stub, "kwfex_backing_raw", ImportName, FT);
            Value *VA = B.CreatePtrToInt(
                SI->getPointerOperand(), I64, "kwfex.gva.addr");
            for (unsigned ChunkIndex = 0; ChunkIndex < ChunkCount; ++ChunkIndex) {
              const unsigned FirstLane = ChunkIndex * ChunkLanes;
              SmallVector<int, 16> Mask;
              for (unsigned Lane = 0; Lane < ChunkLanes; ++Lane)
                Mask.push_back(static_cast<int>(FirstLane + Lane));
              Value *Chunk = B.CreateShuffleVector(
                  ValueToStore, PoisonValue::get(StoreTy), Mask,
                  "kwfex.backing.store.v128.chunk");
              Value *RawChunk = B.CreateBitCast(
                  Chunk, RawVectorTy, "kwfex.backing.store.v128.chunk.bits");
              Value *ChunkVA = VA;
              if (ChunkIndex != 0) {
                const uint64_t ByteOffset = static_cast<uint64_t>(ChunkIndex) * 16;
                ChunkVA = B.CreateAdd(
                    VA, ConstantInt::get(I64, ByteOffset),
                    "kwfex.backing.store.v128.chunk.addr");
              }
              B.CreateCall(Stub, {ChunkVA, RawChunk});
            }
            SI->eraseFromParent();
            continue;
          }
          const bool Low64BackingVector =
              R.Backing && R.Stub == "__kwfex_backing_raw_store_v64";
          if (Low64BackingVector) {
            auto *NarrowVectorTy = cast<FixedVectorType>(StoreTy);
            const unsigned LaneBits = static_cast<unsigned>(
                NarrowVectorTy->getElementType()->getPrimitiveSizeInBits().getFixedValue());
            if (LaneBits == 0 || 128 % LaneBits != 0 ||
                NarrowVectorTy->getNumElements() * LaneBits != 64)
              reject(SI, "INVALID_BACKING_V64_VECTOR_SHAPE");
            auto *WideVectorTy = FixedVectorType::get(
                NarrowVectorTy->getElementType(), 128 / LaneBits);
            SmallVector<int, 8> Mask;
            for (unsigned Lane = 0; Lane < WideVectorTy->getNumElements(); ++Lane)
              Mask.push_back(Lane < NarrowVectorTy->getNumElements()
                                 ? static_cast<int>(Lane)
                                 : -1);
            Value *Wide = B.CreateShuffleVector(
                ValueToStore, PoisonValue::get(StoreTy), Mask,
                "kwfex.backing.store.v64.wide");
            ValueToStore = B.CreateBitCast(Wide, FixedVectorType::get(I64, 2),
                                           "kwfex.backing.store.v64.bits");
            StoreTy = ValueToStore->getType();
          }
          // Match the canonical v128 import type used for wide and low-half
          // stores too. Preserve the bits when the loop uses other lane types.
          if (R.Backing && !Low64BackingVector) {
            Type *RawVectorTy = FixedVectorType::get(I64, 2);
            if (StoreTy != RawVectorTy) {
              ValueToStore = B.CreateBitCast(ValueToStore, RawVectorTy,
                                             "kwfex.backing.store.v128.bits");
              StoreTy = RawVectorTy;
            }
          }
          FunctionType *FT = FunctionType::get(Type::getVoidTy(C), {I64, StoreTy}, false);
          FunctionCallee Stub;
          if (R.Backing) {
            StringRef ImportName = backingImportName(R.Stub);
            if (ImportName.empty()) reject(SI, "INVALID_BACKING_RAW_IMPORT_NAME");
            Stub = addWasmImport(M, R.Stub, "kwfex_backing_raw", ImportName, FT);
          } else {
            Stub = M.getOrInsertFunction(R.Stub, FT);
          }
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
        FunctionCallee Stub;
        if (R.Backing) {
          StringRef ImportName = backingImportName(R.Stub);
          if (ImportName.empty()) reject(SI, "INVALID_BACKING_RAW_IMPORT_NAME");
          Stub = addWasmImport(M, R.Stub, "kwfex_backing_raw", ImportName, FT);
        } else {
          Stub = M.getOrInsertFunction(R.Stub, FT);
        }
        Value *VA = B.CreatePtrToInt(SI->getPointerOperand(), I64, "kwfex.gva.addr");
        B.CreateCall(Stub, {VA, ValueToStore});
        SI->eraseFromParent();
      }
    }

    for (const AtomicRewrite &R : AtomicRewrites) {
      Instruction *At = R.Inst;
      Type *ValueTy = R.ValueTy;
      auto *Load = dyn_cast<LoadInst>(At);
      auto *Store = dyn_cast<StoreInst>(At);
      auto *RMW = dyn_cast<AtomicRMWInst>(At);
      auto *CmpXchg = dyn_cast<AtomicCmpXchgInst>(At);
      if (!Load && !Store && !RMW && !CmpXchg)
        reject(At, "INVALID_GUEST_ATOMIC_REWRITE_KIND");

      const bool NeedsOld = !Store;
      SmallVector<Type *, 4> ParamTypes = {I64};
      if (Store) {
        ParamTypes.push_back(ValueTy);
      } else if (Load) {
        ParamTypes.push_back(I32); // private-memory out-value offset
      } else if (RMW) {
        ParamTypes.push_back(ValueTy);
        ParamTypes.push_back(I32); // private-memory out-old offset
      } else {
        ParamTypes.push_back(ValueTy); // expected
        ParamTypes.push_back(ValueTy); // desired
        ParamTypes.push_back(I32); // private-memory out-old offset
      }
      FunctionType *FT = FunctionType::get(I32, ParamTypes, false);
      const std::string Symbol = "__kwfex_gva_raw_" + R.ImportName;
      FunctionCallee Stub = addWasmImport(M, Symbol, "kwfex_guestva_raw",
                                          R.ImportName, FT);
      Value *Pointer = Load ? Load->getPointerOperand()
                            : Store ? Store->getPointerOperand()
                                    : RMW ? RMW->getPointerOperand()
                                          : CmpXchg->getPointerOperand();

      AllocaInst *OldSlot = nullptr;
      if (NeedsOld) {
        Function *F = At->getFunction();
        IRBuilder<> EntryBuilder(&*F->getEntryBlock().getFirstInsertionPt());
        OldSlot = EntryBuilder.CreateAlloca(ValueTy, nullptr,
                                            "kwfex.atomic.old.value");
      }
      IRBuilder<> B(At);
      Value *VA = B.CreatePtrToInt(Pointer, I64, "kwfex.atomic.guestva");
      SmallVector<Value *, 4> Args = {VA};
      if (Store) {
        Args.push_back(Store->getValueOperand());
      } else if (Load) {
        Args.push_back(B.CreatePtrToInt(OldSlot, I32, "kwfex.atomic.out.offset"));
      } else if (RMW) {
        Args.push_back(RMW->getValOperand());
        Args.push_back(B.CreatePtrToInt(OldSlot, I32, "kwfex.atomic.out.offset"));
      } else {
        Args.push_back(CmpXchg->getCompareOperand());
        Args.push_back(CmpXchg->getNewValOperand());
        Args.push_back(B.CreatePtrToInt(OldSlot, I32, "kwfex.atomic.out.offset"));
      }
      Value *Status = B.CreateCall(Stub, Args, "kwfex.atomic.status");

      // The ABI reports faults as nonzero status. Never consume an out-value
      // or continue the guest operation after a failed/misaligned access.
      BasicBlock *Current = At->getParent();
      Function *F = Current->getParent();
      BasicBlock *Continue = Current->splitBasicBlock(At, "kwfex.atomic.cont");
      Current->getTerminator()->eraseFromParent();
      BasicBlock *Fault = BasicBlock::Create(M.getContext(), "kwfex.atomic.fault",
                                             F, Continue);
      IRBuilder<> Guard(Current);
      Value *Succeeded = Guard.CreateICmpEQ(Status, ConstantInt::get(I32, 0),
                                            "kwfex.atomic.succeeded");
      Guard.CreateCondBr(Succeeded, Continue, Fault);
      IRBuilder<> FaultBuilder(Fault);
      FaultBuilder.CreateCall(Intrinsic::getOrInsertDeclaration(&M, Intrinsic::trap));
      FaultBuilder.CreateUnreachable();

      if (Store) {
        Store->eraseFromParent();
        continue;
      }
      IRBuilder<> ResultBuilder(At);
      Value *OldValue = ResultBuilder.CreateLoad(ValueTy, OldSlot,
                                                 "kwfex.atomic.old.result");
      if (Load) {
        Load->replaceAllUsesWith(OldValue);
        Load->eraseFromParent();
      } else if (RMW) {
        RMW->replaceAllUsesWith(OldValue);
        RMW->eraseFromParent();
      } else {
        Value *SucceededCompare = ResultBuilder.CreateICmpEQ(
            OldValue, CmpXchg->getCompareOperand(), "kwfex.atomic.compare.succeeded");
        Value *Aggregate = UndefValue::get(CmpXchg->getType());
        Aggregate = ResultBuilder.CreateInsertValue(Aggregate, OldValue, 0,
                                                    "kwfex.atomic.cmpxchg.old");
        Aggregate = ResultBuilder.CreateInsertValue(Aggregate, SucceededCompare, 1,
                                                    "kwfex.atomic.cmpxchg.success");
        CmpXchg->replaceAllUsesWith(Aggregate);
        CmpXchg->eraseFromParent();
      }
    }
    errs() << "KWFEX_GUESTVA_ATOMICS_LOWERED operations=" << AtomicRewrites.size()
           << " widths=i32,i64 fault_policy=trap_on_nonzero_status\n";

    for (const BulkRewrite &R : BulkRewrites) {
      MemIntrinsic *MI = R.Inst;
      IRBuilder<> B(MI);
      Value *Dest = B.CreatePtrToInt(MI->getRawDest(), I64, "kwfex.gva.bulk.dest");
      if (R.Backing) {
        Value *Length32 = narrowBackingLength(MI->getLength(), B, MI);
        StringRef ImportName = backingImportName(R.Stub);
        if (ImportName.empty()) reject(MI, "INVALID_BACKING_BULK_IMPORT_NAME");
        if (R.IsFill) {
          auto *MS = cast<MemSetInst>(MI);
          Value *Fill = B.CreateZExt(MS->getValue(), I32,
                                     "kwfex.backing.bulk.fill");
          FunctionType *FT = FunctionType::get(Type::getVoidTy(C),
                                                {I64, I32, I32}, false);
          FunctionCallee Stub = addWasmImport(
              M, R.Stub, "kwfex_backing_raw", ImportName, FT);
          B.CreateCall(Stub, {Dest, Fill, Length32});
        } else {
          auto *MT = cast<MemTransferInst>(MI);
          Value *Source = B.CreatePtrToInt(MT->getRawSource(), I64,
                                           "kwfex.backing.bulk.source");
          FunctionType *FT = FunctionType::get(Type::getVoidTy(C),
                                                {I64, I64, I32}, false);
          FunctionCallee Stub = addWasmImport(
              M, R.Stub, "kwfex_backing_raw", ImportName, FT);
          B.CreateCall(Stub, {Dest, Source, Length32});
        }
        MI->eraseFromParent();
        continue;
      }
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
    uint64_t BackingLoads = 0, BackingStores = 0;
    uint64_t BackingV128Loads = 0, BackingV128Stores = 0;
    uint64_t BackingV64VectorLoads = 0, BackingV64VectorStores = 0;
    uint64_t BackingBulkCopies = 0, BackingBulkFills = 0;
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
      BackingLoads += F.BackingLoads;
      BackingStores += F.BackingStores;
      BackingV128Loads += F.BackingV128Loads;
      BackingV128Stores += F.BackingV128Stores;
      BackingV64VectorLoads += F.BackingV64VectorLoads;
      BackingV64VectorStores += F.BackingV64VectorStores;
      BackingBulkCopies += F.BackingBulkCopies;
      BackingBulkFills += F.BackingBulkFills;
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
           << " memory_fills=" << GuestBulkFills << "\n"
           << "KWFEX_GUESTVA_BACKING_LOWERED loads=" << BackingLoads
           << " stores=" << BackingStores
           << " v128_loads=" << BackingV128Loads
           << " v128_stores=" << BackingV128Stores
           << " v64_vector_loads=" << BackingV64VectorLoads
           << " v64_vector_stores=" << BackingV64VectorStores
           << " memory_copies=" << BackingBulkCopies
           << " memory_fills=" << BackingBulkFills << "\n";
    return PreservedAnalyses::none();
  }
};

class GuestVaEnableSIMD128Pass
    : public PassInfoMixin<GuestVaEnableSIMD128Pass> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    bool Changed = false;
    for (Function &F : M) {
      if (F.isDeclaration()) continue;

      StringRef Current;
      if (F.hasFnAttribute("target-features"))
        Current = F.getFnAttribute("target-features").getValueAsString();

      SmallVector<StringRef, 16> Features;
      Current.split(Features, ',', -1, false);
      std::string Updated;
      raw_string_ostream OS(Updated);
      bool HasSIMD128 = false;
      for (StringRef Feature : Features) {
        if (Feature == "-simd128") continue;
        if (Feature == "+simd128") HasSIMD128 = true;
        if (OS.tell() != 0) OS << ',';
        OS << Feature;
      }
      if (!HasSIMD128) {
        if (OS.tell() != 0) OS << ',';
        OS << "+simd128";
      }
      OS.flush();

      if (Current != StringRef(Updated)) {
        F.addFnAttr("target-features", Updated);
        Changed = true;
      }
    }
    return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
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
                  if (Name == "kwfex-guestva-lower") {
                    MPM.addPass(GuestVaFrontendPass());
                    return true;
                  }
                  if (Name == "kwfex-guestva-hoist-page-slice") {
                    MPM.addPass(GuestVaHoistPageSlicePass(false));
                    return true;
                  }
                  if (Name == "kwfex-guestva-hoist-page-slice-vector") {
                    MPM.addPass(GuestVaHoistPageSlicePass(true));
                    return true;
                  }
                  if (Name == "kwfex-guestva-hoist-page-slice-vector-packed") {
                    MPM.addPass(GuestVaHoistPageSlicePass(true, true));
                    return true;
                  }
                  if (Name == "kwfex-guestva-hoist-private-invariant-loads") {
                    MPM.addPass(GuestVaHoistPrivateInvariantLoadsPass());
                    return true;
                  }
                  if (Name == "kwfex-guestva-enable-simd128") {
                    MPM.addPass(GuestVaEnableSIMD128Pass());
                    return true;
                  }
                  if (Name == "kwfex-narrow-div255") {
                    MPM.addPass(GuestVaNarrowDiv255Pass());
                    return true;
                  }
                  if (Name == "kwfex-narrow-u16-chain") {
                    MPM.addPass(GuestVaNarrowU16ChainPass());
                    return true;
                  }
                  return false;
                });
          }};
}
