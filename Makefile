# make              development firmware: public key, never locks the chip
# make release KEY=<your private key file>    customer firmware
# make test         wallet core under ASan and UBSan
# make fuzz         hostile USB input for two minutes
# make board-test   both images on an emulated board (needs Unicorn, see tests/board)
all:
	firmware/build.sh
release:
	firmware/build.sh release "$(KEY)"
test:
	tests/run.sh
fuzz:
	tests/fuzz.sh
board-test: all
	python3 tests/board/test_board.py build/fw-dev
	python3 tests/board/test_update.py build/fw-dev
clean:
	rm -rf build
.PHONY: all release test fuzz board-test clean
