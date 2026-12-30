# SPDX-License-Identifier: MIT
# GitHub Actions CI build helper for kwfex thunk/service.
# Do NOT run locally on restricted host; invoke from CI workflows only.

CC ?= cc
WITH_ZLIB ?= 0
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic
FREESTANDING_CFLAGS ?= -std=c11 -O2 -ffreestanding -fno-builtin -fno-stack-protector -Wall -Wextra -Werror -Wpedantic
CPPFLAGS :=
LDFLAGS :=
TARGET := test_checksum_service
SVC_SRCS := checksum_service.c checksum_service_v1.c
SRCS := $(SVC_SRCS) test_checksum_service.c
HDRS := checksum_service.h checksum_service_v1.h

ifeq ($(WITH_ZLIB),1)
  CPPFLAGS += -DKWFEX_THUNK_HAVE_ZLIB=1
  ifdef EXPECTED_ZLIB_VERSION
    CPPFLAGS += -DKWFEX_THUNK_EXPECTED_ZLIB_VERSION=\"$(EXPECTED_ZLIB_VERSION)\"
  endif
  LDFLAGS += -lz
  TARGET := test_checksum_service_zlib
endif

.PHONY: all test freestanding clean

all: $(TARGET)

$(TARGET): $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) $(CPPFLAGS) $(SRCS) -o $(TARGET) $(LDFLAGS)

# Verifies zero libc / OS / host-import dependencies (also works with
# CC=clang CFLAGS="" FREESTANDING_CFLAGS="--target=wasm32-unknown-unknown ...").
freestanding: $(SVC_SRCS) $(HDRS)
	$(CC) $(FREESTANDING_CFLAGS) $(CPPFLAGS) -c checksum_service.c -o checksum_service.freestanding.o
	$(CC) $(FREESTANDING_CFLAGS) $(CPPFLAGS) -c checksum_service_v1.c -o checksum_service_v1.freestanding.o

test: $(TARGET)
	./$(TARGET)

clean:
	rm -f test_checksum_service test_checksum_service_zlib *.freestanding.o
