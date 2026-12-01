# SPDX-License-Identifier: MIT

include $(TOPDIR)/rules.mk

PKG_NAME:=uarf
PKG_VERSION:=0.1.1
PKG_RELEASE:=3

PKG_MAINTAINER:=NeolnaX
PKG_LICENSE:=MIT

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

# Keep eBPF ELF relocatable symbols/maps intact for Aya loader; strip uarf-core via Cargo.
RSTRIP:=:
STRIP:=:

UARF_SRC_DIR:=$(abspath $(CURDIR)/../..)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

CARGO_PKG_CONFIG_VARS += CARGO_PROFILE_RELEASE_STRIP=symbols

ifeq ($(filter aarch64 arm powerpc64 riscv64 s390x x86_64,$(ARCH)),)
  UARF_CARGO_EXTRA_ARGS:=--no-default-features
  UARF_INSTALL_EBPF:=0
else ifeq ($(CONFIG_BIG_ENDIAN),y)
  UARF_INSTALL_EBPF:=0
else
  UARF_INSTALL_EBPF:=1
endif

define Package/uarf
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=High-performance Rust User-Agent rewriter (eBPF + Flowtable)
  URL:=https://github.com/NeolnaX/ua2f-rs
  DEPENDS:=$(RUST_ARCH_DEPENDS) +kmod-nft-queue +kmod-nf-conntrack-netlink +kmod-nft-offload +kmod-sched-core +kmod-sched-bpf
endef

define Package/uarf/description
  UARF: Next-generation Rust User-Agent rewriter combining streaming HTTP DFA over NFQUEUE,
  optional Stage-2 Aya eBPF TC fast-path, and Connmark-gated Netfilter Flowtable
  hardware/software offload.
endef

define Package/uarf/conffiles
/etc/config/uarf
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(UARF_SRC_DIR)/Cargo.toml $(UARF_SRC_DIR)/Cargo.lock $(PKG_BUILD_DIR)/
	$(CP) $(UARF_SRC_DIR)/uarf-common $(UARF_SRC_DIR)/uarf-core $(UARF_SRC_DIR)/xtask $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(call Build/Compile/Cargo,uarf-core,$(UARF_CARGO_EXTRA_ARGS))
endef

define Package/uarf/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/uarf-core $(1)/usr/bin/uarf-core
ifeq ($(UARF_INSTALL_EBPF),1)
	$(INSTALL_DIR) $(1)/usr/lib/uarf
	$(INSTALL_DATA) ./files/uarf-ebpf $(1)/usr/lib/uarf/uarf-ebpf
endif
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/iface
	$(INSTALL_CONF) ./files/uarf.config $(1)/etc/config/uarf
	$(INSTALL_BIN) ./files/uarf.init $(1)/etc/init.d/uarf
	$(INSTALL_BIN) ./files/95-uarf.hotplug $(1)/etc/hotplug.d/iface/95-uarf
endef

$(eval $(call BuildPackage,uarf))
