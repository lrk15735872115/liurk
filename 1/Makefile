TOPDIR=$(shell pwd)
SRCDIR:=$(TOPDIR)
OBJDIR:=$(TOPDIR)
TARGET?=device_classify

SOURCES:=$(wildcard $(SRCDIR)/*.c)
OBJECTS:=$(patsubst %.c, %.o, $(SOURCES))

ifneq ($(wildcard $(TOPDIR)/toolchain.mk),)
$(info "Load external toolchain config!")
include $(TOPDIR)/toolchain.mk
endif

STAGING_DIR?=
TOOLCHAIN_PREFIX?=/usr/bin/
BUILD_TARGET?=x86_64-linux-gnu
FILES_DIR?=$(TOPDIR)/files/$(BUILD_TARGET)
INSTALL_DIR?=$(TOPDIR)/install/$(BUILD_TARGET)

EXTLIBS?=$(TOPDIR)/libs/$(BUILD_TARGET)

CC:=$(TOOLCHAIN_PREFIX)gcc

CFLAGS+=$(TOOLCHAIN_CFLAGS)
CFLAGS+=-Os -Wall -Wextra
CFLAGS+=-I$(STAGING_DIR)/usr/include
CFLAGS+=-I$(EXTLIBS)/include/ndpi
# CFLAGS+=-I$(EXTLIBS)/include/pcap

$(info "CFLAGS=[$(CFLAGS)]")

LDFLAGS+=$(TOOLCHAIN_LDFLAGS)
LDFLAGS+=-L$(STAGING_DIR)/usr/lib

$(info "LDFLAGS=[$(LDFLAGS)]")

LIBS+=$(TOOLCHAIN_LIBS)
LIBS+=$(EXTLIBS)/lib/libndpi.a -lm
LIBS+=$(EXTLIBS)/lib/libpcap.a
$(info "LIBS=[$(LIBS)]")

all: clean $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(CFLAGS) $(LDFLAGS) $^ $(LIBS) -o $@

clean:
	rm -rf *.o $(TARGET) $(INSTALL_DIR) || true

install: all
	mkdir -p $(INSTALL_DIR)/$(TARGET)/bin
	cp -ra $(TARGET) $(INSTALL_DIR)/$(TARGET)/bin/
ifneq ($(wildcard $(FILES_DIR)),)
	cp -ra $(FILES_DIR)/* $(INSTALL_DIR)/$(TARGET)/
endif
	cd $(INSTALL_DIR) && tar -czf $(TARGET).tar.gz $(TARGET)/

lint:
	find $(SRCDIR) -iname "*.[ch]" | xargs clang-format -i
