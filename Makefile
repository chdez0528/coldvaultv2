# make              development firmware: public key, never locks the chip
# make release KEY=<your private key file> SLHKEY=<your quantum-safe private key file>    customer firmware
# make check FILE=<released .cvf or factory file>    does it match this source?
# make test         wallet core under ASan and UBSan
# make fuzz         hostile USB input for two minutes
# make case         case parts for a 3D printer (needs numpy and scikit-image)
# make board-test   both images on an emulated board (needs Unicorn, see tests/board)
all:
	firmware/build.sh
release:
	firmware/build.sh release "$(KEY)" "$(SLHKEY)"
check:
	firmware/build.sh check "$(FILE)"
test:
	tests/run.sh
fuzz:
	tests/fuzz.sh
board-test: all
	python3 tests/board/test_board.py build/fw-dev
	python3 tests/board/test_update.py build/fw-dev
	python3 tests/board/test_leaks.py build/fw-dev
	python3 tests/board/test_hardening.py build/fw-dev
	python3 tests/board/test_change_pin.py build/fw-dev
	python3 tests/board/test_radio.py build/fw-dev
	python3 tests/board/test_coins.py build/fw-dev
	rm -rf build/fw-off && cp -r build/fw-dev build/fw-keep && ALARM=off firmware/build.sh && mv build/fw-dev build/fw-off && mv build/fw-keep build/fw-dev
	python3 tests/board/test_first_start.py build/fw-off build/fw-dev
case:
	python3 hardware/case/check_fit.py && python3 hardware/case/make_case.py hardware/case
clean:
	rm -rf build
.PHONY: all release check test fuzz board-test case clean
