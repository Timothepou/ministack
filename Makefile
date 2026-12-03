# ministack — pile IPv4 simulée en espace utilisateur (Ethernet, ARP, IPv4, fragments, ICMP, UDP, TCP, DNS)
CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -Wpedantic -g -O0
LDFLAGS ?=

BUILD    := build
LIB_MODS := util opt buf addr cksum clock log pcap eth arp ipv4 frag route icmp udp tcp dns \
            dissect config pktscript stack
LIB_SRC  := $(LIB_MODS:%=src/%.c)
LIB_OBJ  := $(LIB_MODS:%=$(BUILD)/obj/%.o)
LIB_HDR  := $(wildcard src/*.h)
TOOLS    := pktdump pktgen stacksim routecalc ipfrag
TOOL_BIN := $(TOOLS:%=$(BUILD)/bin/%)
TEST_SRC := $(wildcard tests/*.c)

SAN_CFLAGS  := -std=c11 -Wall -Wextra -Wpedantic -g -O1 -fsanitize=address,undefined \
               -fno-omit-frame-pointer -fno-sanitize-recover=all
SAN_LDFLAGS := -fsanitize=address,undefined

.PHONY: all tools test test-O2 sanitize validate validate-O2 validate-sanitize clean FORCE

# Témoin des options : tout est recompilé quand CC, CFLAGS ou LDFLAGS changent.
FLAGS_STAMP := $(BUILD)/flags.stamp
FLAGS_LINE  := $(CC) $(CFLAGS) $(LDFLAGS)

all: $(BUILD)/libministack.a $(TOOL_BIN)

tools: $(TOOL_BIN)

$(BUILD)/obj $(BUILD)/bin:
	mkdir -p $@

$(FLAGS_STAMP): FORCE | $(BUILD)/obj
	@echo '$(FLAGS_LINE)' | cmp -s - $@ || echo '$(FLAGS_LINE)' > $@

$(BUILD)/obj/%.o: src/%.c $(LIB_HDR) $(FLAGS_STAMP) | $(BUILD)/obj
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/libministack.a: $(LIB_OBJ)
	rm -f $@
	ar rcs $@ $(LIB_OBJ)

$(BUILD)/bin/%: tools/%.c $(BUILD)/libministack.a $(LIB_HDR) $(FLAGS_STAMP) | $(BUILD)/bin
	$(CC) $(CFLAGS) -Isrc $< $(BUILD)/libministack.a $(LDFLAGS) -o $@

$(BUILD)/test_ministack: $(TEST_SRC) $(BUILD)/libministack.a $(LIB_HDR) $(FLAGS_STAMP)
	$(CC) $(CFLAGS) -Isrc $(TEST_SRC) $(BUILD)/libministack.a $(LDFLAGS) -o $@

test: $(BUILD)/test_ministack
	./$(BUILD)/test_ministack

test-O2:
	$(MAKE) clean
	$(MAKE) test CFLAGS="-std=c11 -Wall -Wextra -Wpedantic -g -O2"

sanitize:
	$(MAKE) clean
	$(MAKE) test CFLAGS="$(SAN_CFLAGS)" LDFLAGS="$(SAN_LDFLAGS)"

validate: all
	BIN_DIR=$(CURDIR)/$(BUILD)/bin ./validation/run.sh

validate-O2:
	$(MAKE) clean
	$(MAKE) validate CFLAGS="-std=c11 -Wall -Wextra -Wpedantic -g -O2"

validate-sanitize:
	$(MAKE) clean
	$(MAKE) validate CFLAGS="$(SAN_CFLAGS)" LDFLAGS="$(SAN_LDFLAGS)"

clean:
	rm -rf $(BUILD) validation/.out
