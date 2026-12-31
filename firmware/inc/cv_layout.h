/* Flash map, 2 MB, 8 KB pages. Shared by the bootloader, the app and the signer. */
#ifndef CV_LAYOUT_H
#define CV_LAYOUT_H
#define FL_PAGE        0x2000U
#define FL_BOOT        0x08000000U   /* 64 KB, write-protected once sealed */
#define FL_APP         0x08010000U   /* running image: header, then code */
#define FL_SLOT_SIZE   0x000E0000U   /* 896 KB */
#define FL_VAULT       0x080F0000U   /* encrypted wallet, two pages in turn */
#define FL_DEVICE      0x080F4000U   /* per-device chip keys, two pages in turn */
#define FL_FLOOR       0x080F8000U   /* lowest version the bootloader accepts */
#define FL_RADIO       0x080FA000U   /* paired apps, two pages in turn */
#define FL_CERT        0x080FE000U   /* the maker's SLH-DSA certificate, written once at the factory */
#define FL_STAGE       0x08100000U   /* update waiting to be installed */
#define FL_END         0x08200000U

#define IMG_HDR        9216U         /* multiple of 1024: the vector table follows */
#define IMG_SIGNED     960U          /* header bytes covered by both signatures */
#define IMG_MAGIC      0x32465643U   /* "CVF2" */
#define IMG_HW         0x35385543U   /* "CU85" */

/* Word 0 and 1 of SRAM1: "restart into the update screen". */
#define BOOT_FLAG_ADDR 0x20000000U
#define BOOT_FLAG_A    0x55504454U
#define BOOT_FLAG_B    (~BOOT_FLAG_A)

/* Word 2 and 3: the alarms the bootloader found and cleared, and the same XOR the mark. */
#define TAMP_SEEN_ADDR 0x20000008U
#define TAMP_SEEN_MARK 0x504D4154U
#endif
