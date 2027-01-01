# From blank board to customer

The product was called ColdVault before, and `azael-sign` was `coldvault-sign`. Key files keep the names they were made with (`coldvault-private.key` and so on): a key works under any file name, so there is no need to make or rename one.

## Once: make your signing key

On your own computer, not a shared one:

    azael-sign keygen coldvault-private.key firmware/keys/release_key.c

- `coldvault-private.key` signs every update you will ever ship. **Keep two offline copies. Never send it to anyone or put it on GitHub.** If you lose it, sealed devices can never be updated again. If it leaks, someone else can sign for them.
- `release_key.c` is public. Commit it.

And a second signing key, which is meant to hold against quantum computers:

    azael-sign keygen-slh coldvault-slh-private.key firmware/keys/release_slh_key.c

- Every update carries both signatures, and a device installs nothing that lacks one. **Losing either key ends updates for sealed devices**, so back this one up like the first: two offline copies.
- `release_slh_key.c` is public. Commit it.

And the key that marks devices as yours:

    azael-sign genuine-key coldvault-genuine.key firmware/keys/genuine_key.c app/internal/genuine/maker.pub

    azael-sign genuine-key-slh coldvault-genuine-slh.key firmware/keys/genuine_slh_key.c app/internal/genuine/maker-slh.pub

- The second one is the quantum-safe partner of the first. A device needs both certificates to be called genuine, so keep the two private files together.
- `coldvault-genuine.key` is used at the factory for every device, so keep it on a different computer from the signing key. If it leaks, someone can make fakes that pass the check, but cannot sign firmware.
- Commit the public files and rebuild the app: they are public, and the ones in the repository are for development only.

## Each version

1. Raise the number in `core/app/include/cv_version.h`.
2. `make release KEY=coldvault-private.key SLHKEY=coldvault-slh-private.key`. The oldest version a device still accepts afterwards is 1.4.0. Set `FLOOR=1.5.0`, for example, before it to raise that after a security fix.
3. You get `azael-X.Y.Z.cvf` for customers' updates and `azael-X.Y.Z-factory.bin` for new boards.
4. Commit everything, including `firmware/keys/release_key.c`, `release_slh_key.c`, `genuine_key.c` and `genuine_slh_key.c`, and tag that commit `vX.Y.Z`. Then run `make check FILE=<the .cvf>` in a fresh copy of the repository: it must say `MATCH`, or customers cannot check the file either.

Release builds need clang, lld and llvm 18.1.3, as in Ubuntu 24.04. To move to another compiler, change `LLVM` in `firmware/build.sh` as part of a new version.

## Each board

1. Hold SW1, tap SW2, release SW1. Then `dfu-util -a 0 -s 0x08000000:leave -D azael-X.Y.Z-factory.bin`
2. **Factory setup** appears. Hold OK. The device gives its two security chips their own keys, and the SE050 stops answering anyone without them. Permanent. If it says that the SE050 still answers without its channel, do not use that board.
3. **Seal device** appears. Hold OK for 5 seconds. Permanent: debug port, factory loader and bootloader changes are off for good.
4. The device now shows **FACTORY: not certified yet. Do not ship.** Connect USB and run `azael-sign certify coldvault-genuine.key coldvault-genuine-slh.key`. This works once per device.
5. The device shows New wallet. Pack it. Never set up a wallet for a customer.

The Bluetooth chip needs nothing: the main chip loads it the first time Bluetooth is switched on, and again after an update. The switch SW4 at the edge must be on for that.

Do not seal a board with firmware older than 1.4: its bootloader stays for good, and only the one from 1.4 supports the alarm and checks both signatures.

**Do steps 2 to 4 on a few boards first and test them fully.** To certify a test board that runs a development build, use `azael-sign certify dev dev`: the app then calls it a development device, never genuine. Development builds (`make`) never seal, show DEVELOPMENT on screen, and run the same code otherwise.

## The first board of a design

Nothing has met real chips yet, so switch things on one at a time. Use development builds only: they never seal. Stop at the first step that fails, and write down what the screen says.

1. `ALARM=off firmware/build.sh`, and load its factory file as in "Each board", step 1. Nothing permanent has happened yet. Check the screen, all three buttons and that the computer sees the USB device.
2. **Factory setup**, hold OK. This is permanent for the two security chips, and their new keys exist only in this board's flash: never erase the whole chip afterwards.
3. Create a wallet, write the words down, lock, unlock. Enter one wrong PIN, then the right one. Pull the power and unlock again. Erase, and restore from the words. Then a small test payment, then Bluetooth.
4. `firmware/build.sh`, and install its `.cvf` from the app. That tests an update too, and switches the alarm on. An alarm locks and restarts the device and says why; it never erases the wallet. After one, it is switched on again only once the PIN was entered. If it goes off in normal use, load the first build again and note the reason shown.
5. Let it run cold, warm, on a low battery and through sleep before you trust the alarm. See O13 in `docs/AUDIT.md`.
6. On a board you can spare: `CHANNEL=required firmware/build.sh`, and install its `.cvf`. From then on its SE050 refuses unencrypted commands, for good. Check that it starts, unlocks, pays, and passes the genuine check, also after pulling the power. Customer builds always do this, so do it before the first one.

Use no real money on a development build.

## Updating a customer's device

Azael app, Settings, Update firmware. If the app on the device does not start: hold SW3 (next) while it starts, and the update screen opens. The wallet stays on the device.

## Before the first sale

- Real USB vendor and product numbers. The ones in `cv_board.h` belong to pid.codes and must be registered.
- The open items in `AUDIT.md`, O1 and O2 first.
- A Bluetooth qualification (Bluetooth SIG) if you use the Bluetooth name.
- CE/FCC testing and battery shipping rules (UN 38.3).
- License texts: give `LICENSE`, `COPYRIGHT.md` and the license texts of the other projects it lists with the app download and the device. Their licenses ask for it.

## Case and battery

`hardware/case/make_case.py` writes the three parts for a 3D printer: 45.2 x 45.7 x 13.1 mm, with the battery behind the board. `check_fit.py` puts every part into it and looks for collisions.

- **Battery:** 303030 LiPo, 3.7 V, 210 to 300 mAh depending on the maker, with a protection circuit, at most 3.0 x 30 x 32 mm including that circuit. The charger is set to 100 mA, so a full charge takes 3 to 4 hours. Check that the cell allows 100 mA charging.
- **Between battery and board:** a 0.2 mm insulating sheet over the parts, for example Kapton or fish paper. Fix the battery to the back, not to the board. Leave the 0.3 mm gap free: cells swell with age. No solder point or wire end may press on it.
- **Antenna:** keep the battery and its wires below the frame in the back. The top 10 mm of the case belong to the Bluetooth antenna.
- **Leave CN1 off** and solder the battery wires to its pads. The connector is taller than anything else on the back and would add more than 2 mm.
- **Check plus and minus with a meter first.** There is no standard for these plugs, and reversed wires destroy the board. BAT+ is the CN1 pad nearer to the switch SW4 (y = 103.0), GND the one further away (y = 105.0).
- **Screen:** a 1.54 inch ST7789, 240 x 240, 12 pins at 0.5 mm. Before connecting it, compare its pins with `PINMAP.md`: 1 GND, 2 LED-, 3 LED+, 4 VDD, 5 and 6 GND, 7 D/C, 8 CS, 9 SCL, 10 SDA, 11 RESET, 12 GND. FPC1 opens towards the top of the case, so check that the ribbon is long enough and does not arrive reversed. Set `WINDOW_UP` in the case and `CV_DISP_MADCTL` in `cv_board.h` to match.
- Print one case and try it with real parts before ordering more. Close it with a thin line of glue: opening it then leaves marks.
