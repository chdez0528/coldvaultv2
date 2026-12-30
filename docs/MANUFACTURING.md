# From blank board to customer

## Once: make your signing key

On your own computer, not a shared one:

    coldvault-sign keygen coldvault-private.key firmware/keys/release_key.c

- `coldvault-private.key` signs every update you will ever ship. **Keep two offline copies. Never send it to anyone or put it on GitHub.** If you lose it, sealed devices can never be updated again. If it leaks, someone else can sign for them.
- `release_key.c` is public. Commit it.

## Each version

1. Raise the number in `core/app/include/cv_version.h`.
2. `make release KEY=coldvault-private.key`. Set `FLOOR=1.2.0` before it when older versions must no longer install, for example after a security fix.
3. You get `coldvault-X.Y.Z.cvf` for customers' updates and `coldvault-X.Y.Z-factory.bin` for new boards.

## Each board

1. Hold SW1, tap SW2, release SW1. Then `dfu-util -a 0 -s 0x08000000:leave -D coldvault-X.Y.Z-factory.bin`
2. **Factory setup** appears. Hold OK. The device gives its two security chips their own keys. Permanent.
3. **Seal device** appears. Hold OK for 5 seconds. Permanent: debug port, factory loader and bootloader changes are off for good.
4. The device shows New wallet. Pack it. Never set up a wallet for a customer.

**Do steps 2 and 3 on a few boards first and test them fully.** Development builds (`make`) never seal, show DEVELOPMENT on screen, and run the same code otherwise.

## Updating a customer's device

ColdVault app, Settings, Update firmware. If the app on the device does not start: hold SW3 (next) while it starts, and the update screen opens. The wallet stays on the device.

## Before the first sale

- Real USB vendor and product numbers. The ones in `cv_board.h` belong to pid.codes and must be registered.
- The open items in `AUDIT.md`, O1 and O2 first.
- CE/FCC testing and battery shipping rules (UN 38.3).
