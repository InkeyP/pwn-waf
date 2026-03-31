# ==================== USER CONFIG ====================
# Working mode: ptrace, proxy, or embed
#   ptrace — trace external binary via ptrace
#   proxy  — TCP proxy with traffic capture
#   embed  — embed binary INTO pwn_waf, execute from memory (memfd)
#            for chroot environments where you can only write one file
MODE       ?= embed

# Ptrace/embed mode settings
ELF_PATH   ?= ./pwn
ARCH       ?= 64
AUTO_RESTART ?= 0

# Proxy mode settings
LISTEN_PORT   ?= 9999
FORWARD_PORT  ?= 10001
FORWARD_HOST  ?= 127.0.0.1
SAVE_PCAP     ?= 1

# Common
LOG_PATH           ?= /home/awduser/waf
TIMEOUT            ?= 60
ENABLE_WAF         ?= 0
BLOCK_EXECVE       ?= 0
BLOCK_REVERSE_SHELL ?= 0

# Debug (set to 1 to enable)
DEBUG ?= 0
# =====================================================

CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -std=gnu11
LDFLAGS = -static

SOURCES = main.c tracer.c proxy.c logger.c waf.c utils.c pcap_writer.c
TARGET  = pwn_waf

DEFINES = -DWAF_MODE_$(MODE) \
          -DELF='"$(ELF_PATH)"' \
          -DARCH=$(ARCH) \
          -DAUTO_RESTART=$(AUTO_RESTART) \
          -DLISTEN_PORT=$(LISTEN_PORT) \
          -DFORWARD_PORT=$(FORWARD_PORT) \
          -DFORWARD_HOST='"$(FORWARD_HOST)"' \
          -DSAVE_PCAP=$(SAVE_PCAP) \
          -DLOG_PATH='"$(LOG_PATH)"' \
          -DTIMEOUT_SEC=$(TIMEOUT) \
          -DENABLE_WAF=$(ENABLE_WAF) \
          -DBLOCK_EXECVE=$(BLOCK_EXECVE) \
          -DBLOCK_REVERSE_SHELL=$(BLOCK_REVERSE_SHELL)

ifeq ($(DEBUG),1)
  DEFINES += -DDEBUG
  CFLAGS  += -g
endif

.PHONY: all clean demo

all: $(TARGET)

# Embed mode: generate embedded_elf.h from target binary first
ifeq ($(MODE),embed)
$(TARGET): embedded_elf.h $(SOURCES)
	$(CC) $(CFLAGS) $(DEFINES) $(LDFLAGS) -o $@ $(SOURCES)

embedded_elf.h: $(ELF_PATH)
	@printf '[*] Embedding %s (%s bytes)...\n' "$(ELF_PATH)" "$$(wc -c < '$(ELF_PATH)' | tr -d ' ')"
	@printf '#ifndef EMBEDDED_ELF_H\n#define EMBEDDED_ELF_H\nstatic const unsigned char embedded_elf[] = {\n' > $@
	@hexdump -ve '1/1 "0x%02x,"' '$(ELF_PATH)' >> $@
	@printf '\n};\nstatic const unsigned int embedded_elf_len = %u;\n#endif\n' "$$(wc -c < '$(ELF_PATH)' | tr -d ' ')" >> $@
	@printf '[+] embedded_elf.h generated (%s bytes)\n' "$$(wc -c < $@ | tr -d ' ')"
else
$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) $(DEFINES) $(LDFLAGS) -o $@ $^
endif

demo: demo.c
	$(CC) -Wall -O2 -o demo demo.c

clean:
	rm -f $(TARGET) demo embedded_elf.h
