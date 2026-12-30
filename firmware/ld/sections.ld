/* SRAM1 framebuffer and general data, SRAM2 secrets and stack. The chip denies
 * debuggers SRAM2 even at protection level 1. TrustZone is off (factory default). */
SECTIONS {
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .text : { *(.text*) *(.rodata*) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  .stack (NOLOAD) : { . = ALIGN(8); _stack_limit = .; . += STACK; _estack = .; } > SRAM2
  .secrets (NOLOAD) : { . = ALIGN(8); _ssecret = .; *cv_app*.o(.bss*) *cv_ble*.o(.bss*) *cv_libc*.o(.bss*) *se050*.o(.bss*) *store*.o(.bss*) *cv_entropy*.o(.bss*) *bip39*.o(.bss*) *cv_app*.o(.data*) *(.secret*) . = ALIGN(8); _esecret = .; } > SRAM2
  .data : { . = ALIGN(8); _sdata = .; *(.data*) . = ALIGN(16); _edata = .; } > RAM AT > FLASH
  _sidata = LOADADDR(.data);
  .bss (NOLOAD) : { . = ALIGN(8); _sbss = .; *(.bss*) *(COMMON) . = ALIGN(8); _ebss = .; } > RAM
}
_flash_end = LOADADDR(.data) + SIZEOF(.data);
