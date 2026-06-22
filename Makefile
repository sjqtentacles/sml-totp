# sml-totp build
#
#   make            build the test binary with MLton (default)
#   make test       build + run tests under MLton
#   make test-poly  run tests under Poly/ML (use-and-run; no link step)
#   make all-tests  run the suite under both compilers
#   make example    build + run the demo
#   make clean      remove build artifacts
#
# Layout B (dependent): own sources live in src/; sml-crypto, sml-codec and
# sml-base32 are vendored under lib/ and loaded first (sml-crypto re-exports the
# codec, so the totp sources see Sha1 / Sha256 / Sha512 / Hmac; sml-base32 gives
# Base32).

MLTON      ?= mlton
POLY       ?= poly
BIN        := bin
CODECDIR   := lib/github.com/sjqtentacles/sml-codec
CRYPTODIR  := lib/github.com/sjqtentacles/sml-crypto
BASE32DIR  := lib/github.com/sjqtentacles/sml-base32
TEST_MLB   := test/test.mlb
SRCS       := $(wildcard $(CODECDIR)/* $(CRYPTODIR)/* $(BASE32DIR)/* src/* test/*.sml) $(TEST_MLB)

.PHONY: all test poly test-poly all-tests example clean

all: $(BIN)/test-mlton

example: $(BIN)/demo
	./$(BIN)/demo

$(BIN)/demo: $(SRCS) examples/demo.sml examples/sources.mlb | $(BIN)
	$(MLTON) -output $@ examples/sources.mlb

$(BIN)/test-mlton: $(SRCS) | $(BIN)
	$(MLTON) -output $@ $(TEST_MLB)

test: $(BIN)/test-mlton
	$(BIN)/test-mlton

# Poly/ML has no native .mlb support; the suite runs at top level and exits on
# its own. Load the vendored codec/crypto/base32 sources (in dependency order),
# then the totp sources, then the test driver.
poly test-poly:
	printf 'use "$(CODECDIR)/base16.sig";\nuse "$(CODECDIR)/base16.sml";\nuse "$(CODECDIR)/sha1.sig";\nuse "$(CODECDIR)/sha1.sml";\nuse "$(CODECDIR)/sha256.sig";\nuse "$(CODECDIR)/sha256.sml";\nuse "$(CODECDIR)/sha512.sig";\nuse "$(CODECDIR)/sha512.sml";\nuse "$(CRYPTODIR)/hmac.sig";\nuse "$(CRYPTODIR)/hmac.sml";\nuse "$(BASE32DIR)/base32.sig";\nuse "$(BASE32DIR)/base32.sml";\nuse "src/totp.sig";\nuse "src/totp.sml";\nuse "test/harness.sml";\nuse "test/support.sml";\nuse "test/test_hotp.sml";\nuse "test/test_totp.sml";\nuse "test/test_verify.sml";\nuse "test/entry.sml";\nuse "test/main.sml";\n' | $(POLY) -q --error-exit

all-tests: test test-poly

$(BIN):
	mkdir -p $(BIN)

clean:
	rm -f $(BIN)/test-mlton $(BIN)/demo
