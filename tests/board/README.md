# Emulated board

Runs `boot.elf` and `app.elf` unchanged on [Unicorn](https://github.com/unicorn-engine/unicorn) (Cortex-M33), with models of the flash, screen, buttons, USB port, SE050C1 and ATECC608B.

Build Unicorn with its Python binding, install Python `cryptography`, then set `UNICORN_INC` to Unicorn's `include` folder and `PYTHONPATH` to its Python binding.

    python3 tests/board/test_board.py   build/fw-dev      # setup, PIN, signing, erase, flash rollback
    python3 tests/board/test_update.py  build/fw-dev      # secure boot, updates, power cuts, sleep
    python3 tests/board/test_leaks.py   build/fw-dev      # secrets in RAM and on the wires
    python3 tests/board/test_coins.py   build/fw-dev      # one payment per coin of tests/vectors.txt
    python3 tests/board/test_release.py build/fw-release build/fw-dev   # sealing

The chip models follow the public documents. They cannot prove that the real parts behave the same.
