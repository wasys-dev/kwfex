# SPDX-License-Identifier: MIT
# GitHub Actions CI build helper for kwfex thunk/service.
# Do NOT run locally on restricted host; invoke from CI workflows only.

CC ?= cc
WITH_ZLIB ?= 0
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic
CPPFLAGS :=
LDFLAGS :=
TARGET := test_checksum_service

ifeq ($(WITH_ZLIB),1)
  CPPFLAGS += -DKWFEX_THUNK_HAVE_ZLIB=1
  ifdef EXPECTED_ZLIB_VERSION
    CPPFLAGS += -DKWFEX_THUNK_EXPECTED_ZLIB_VERSION=\"$(EXPECTED_ZLIB_VERSION)\"
  endif
  LDFLAGS += -lz
  TARGET := test_checksum_service_zlib
endif

.PHONY: all test clean

all: $(TARGET)

$(TARGET): checksum_service.c test_checksum_service.c checksum_service.h
	$(CC) $(CFLAGS) $(CPPFLAGS) checksum_service.c test_checksum_service.c -o $(TARGET) $(LDFLAGS)

test: $(TARGET)
	./$(TARGET)

clean:
	rm -f test_checksum_service test_checksum_service_zlib
