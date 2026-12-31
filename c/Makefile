# Ace ID C SDK build.
#
#   make            build the static library (no network deps)
#   make AID_WITH_CURL=1   also build the libcurl transport
#   make test       run the crypto + SDK test suites
#
# The SDK core needs only a C11 compiler and POSIX threads; crypto is
# implemented in-tree.

CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O2 -g
WARN    := -Wall -Wextra -Werror
STD     := -std=c11
CPPFLAGS += -Iinclude -Isrc -D_POSIX_C_SOURCE=200809L

AID_WITH_CURL ?= 0
ifeq ($(AID_WITH_CURL),1)
CPPFLAGS += -DAID_WITH_CURL
LDLIBS_CURL := -lcurl
endif

LIB_SOURCES := \
	src/sha.c src/big.c src/ec.c src/rsa.c src/ed25519.c src/aes_gcm.c \
	src/json.c src/util.c src/errors.c src/url.c src/http.c \
	src/storage.c src/oidc.c src/client.c src/http_curl.c
LIB_OBJECTS := $(LIB_SOURCES:.c=.o)

BUILD_DIR := build
CONFIG_STAMP := $(BUILD_DIR)/.config

all: $(BUILD_DIR)/libaceid.a

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# Rebuild the library if AID_WITH_CURL changes; otherwise make would
# silently reuse objects compiled with the other transport configuration.
$(CONFIG_STAMP): FORCE | $(BUILD_DIR)
	@printf '%s\n' '$(AID_WITH_CURL)' > $@.tmp
	@if test -f $@ && cmp -s $@.tmp $@; then rm -f $@.tmp; else mv $@.tmp $@; fi

$(BUILD_DIR)/libaceid.a: $(LIB_OBJECTS) | $(BUILD_DIR)
	$(AR) rcs $@ $(LIB_OBJECTS)

%.o: %.c $(CONFIG_STAMP)
	$(CC) $(CPPFLAGS) $(STD) $(WARN) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/crypto_test: tests/crypto_test.c $(BUILD_DIR)/libaceid.a
	$(CC) $(CPPFLAGS) $(STD) $(WARN) $(CFLAGS) -o $@ tests/crypto_test.c $(BUILD_DIR)/libaceid.a -lm

$(BUILD_DIR)/sdk_test: tests/sdk_test.c $(BUILD_DIR)/libaceid.a
	$(CC) $(CPPFLAGS) $(STD) $(WARN) $(CFLAGS) -o $@ tests/sdk_test.c $(BUILD_DIR)/libaceid.a -pthread -lm $(LDLIBS_CURL)

test-crypto: $(BUILD_DIR)/crypto_test
	./$(BUILD_DIR)/crypto_test

test-sdk: $(BUILD_DIR)/sdk_test
	./$(BUILD_DIR)/sdk_test

conformance: $(BUILD_DIR)/sdk_test
	./$(BUILD_DIR)/sdk_test ../conformance/oidc-vectors.json

test: test-crypto test-sdk

clean:
	rm -f $(LIB_OBJECTS)
	rm -rf $(BUILD_DIR)

FORCE:

.PHONY: all test test-crypto test-sdk conformance clean FORCE
