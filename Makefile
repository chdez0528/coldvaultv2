# make            build the bring-up firmware (clang + lld)
# make test       run the host tests; see README for the three libraries
CC := clang
FW := $(wildcard firmware/src/*.c)
CF := --target=thumbv8m.main-none-eabi -mcpu=cortex-m33 -mfloat-abi=soft -mthumb -ffreestanding \
      -fno-builtin -Os -g -std=gnu11 -Wall -Wextra -Werror -Wshadow -ffunction-sections -fdata-sections \
      -DSTM32U585xx -Ifirmware/inc -isystem third_party/cmsis
all: build/coldvault-bringup.bin
build/coldvault-bringup.elf: $(FW) firmware/stm32u585.ld $(wildcard firmware/inc/*.h)
	@mkdir -p build
	$(CC) $(CF) $(FW) -nostdlib -fuse-ld=lld -Wl,--gc-sections -Wl,-T,firmware/stm32u585.ld -o $@
%.bin: %.elf
	llvm-objcopy -O binary $< $@
test:
	tests/run.sh
clean:
	rm -rf build
.PHONY: all test clean
