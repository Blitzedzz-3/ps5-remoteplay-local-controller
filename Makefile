ifndef PS5_PAYLOAD_SDK
$(error PS5_PAYLOAD_SDK is undefined; set it to a ps5-payload-sdk v0.50 tree)
endif
PS5_HOST ?= ps5
PS5_PORT ?= 9021

CC_BIN := $(PS5_PAYLOAD_SDK)/bin/prospero-clang
STRIP_BIN := $(PS5_PAYLOAD_SDK)/bin/prospero-strip
ELF := rplc.elf
SRCS := main.c rplc_log.c rplc_proc.c rplc_dump.c rplc_patch.c rplc_modules.c \
        io.c self.c self-prospero.c sha256.c
CFLAGS := -Wall -Wextra -Wno-sign-compare -O2
LDLIBS := -lkernel

all: $(ELF)

rplc_raw.elf: $(SRCS)
	$(CC_BIN) $(CFLAGS) -o $@ $(SRCS) $(LDLIBS)

rplc_stripped.elf: rplc_raw.elf
	$(STRIP_BIN) -s $< -o $@

# sdk v0.50 doesn't know about 14.23 in its crt fw switch yet, so flip the one
# 0x14220000 compare to 0x14230000 after linking. same fix the kdump payload used.
$(ELF): rplc_stripped.elf patch_fw_1422_to_1423.py
	python3 patch_fw_1422_to_1423.py rplc_stripped.elf $(ELF)

clean:
	rm -f rplc.elf rplc_raw.elf rplc_stripped.elf

test: $(ELF)
	nc -q 0 $(PS5_HOST) $(PS5_PORT) < $(ELF)

.PHONY: all clean test
