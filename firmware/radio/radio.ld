ENTRY(Reset_Handler)
MEMORY { FLASH (rx) : ORIGIN = 0x0, LENGTH = 256K  RAM (rw) : ORIGIN = 0x20000000, LENGTH = 256K }
SECTIONS
{
  .text : { KEEP(*(.isr_vector)) . = 0x200; KEEP(*(.build_id)) *(.text*) *(.rodata*) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  . = ALIGN(4); __etext = .;
  .data : { __data_start__ = .; *(vtable) *(.data*) . = ALIGN(4); __data_end__ = .; } > RAM AT > FLASH
  __etext = LOADADDR(.data);
  .bss (NOLOAD) : { __bss_start__ = .; *(.bss*) *(COMMON) . = ALIGN(8); __bss_end__ = .; } > RAM
  __HeapBase = .;                                   /* FreeRTOS uses everything from here to the interrupt stack */
  __StackTop = 0x20040000; __StackLimit = __StackTop - 2048;
  /DISCARD/ : { *(.ARM.extab*) *(.comment) }
}
