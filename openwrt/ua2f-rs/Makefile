# SPDX-License-Identifier: MIT

include $(TOPDIR)/rules.mk

PKG_NAME:=ua2f-rs
PKG_VERSION:=0.1.1
PKG_RELEASE:=3

PKG_MAINTAINER:=NeolnaX
PKG_LICENSE:=MIT

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

# Keep eBPF ELF relocatable symbols/maps intact for Aya loader; strip ua2f-core via Cargo.
RSTRIP:=:
STRIP:=:

UA2F_RS_SRC_DIR:=$(abspath $(CURDIR)/../..)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

CARGO_PKG_CONFIG_VARS += CARGO_PROFILE_RELEASE_STRIP=symbols

ifeq ($(filter aarch64 arm powerpc64 riscv64 s390x x86_64,$(ARCH)),)
  UA2F_CARGO_EXTRA_ARGS:=--no-default-features
  UA2F_INSTALL_EBPF:=0
else ifeq ($(CONFIG_BIG_ENDIAN),y)
  UA2F_INSTALL_EBPF:=0
else
  UA2F_INSTALL_EBPF:=1
endif

define Package/ua2f-rs
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=High-performance Rust User-Agent rewriter (eBPF + Flowtable)
  URL:=https://github.com/NeolnaX/ua2f-rs
  DEPENDS:=$(RUST_ARCH_DEPENDS) +kmod-nft-queue +kmod-nf-conntrack-netlink +kmod-nft-offload +kmod-sched-core +kmod-sched-bpf
endef

define Package/ua2f-rs/description
  Next-generation Rust User-Agent rewriter combining streaming HTTP DFA over NFQUEUE,
  optional Stage-2 Aya eBPF TC fast-path, and Connmark-gated Netfilter Flowtable
  hardware/software offload.
endef

define Package/ua2f-rs/conffiles
/etc/config/ua2f_rs
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(UA2F_RS_SRC_DIR)/Cargo.toml $(UA2F_RS_SRC_DIR)/Cargo.lock $(PKG_BUILD_DIR)/
	$(CP) $(UA2F_RS_SRC_DIR)/ua2f-common $(UA2F_RS_SRC_DIR)/ua2f-core $(UA2F_RS_SRC_DIR)/xtask $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(call Build/Compile/Cargo,ua2f-core,$(UA2F_CARGO_EXTRA_ARGS))
endef

define Package/ua2f-rs/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/ua2f-core $(1)/usr/bin/ua2f-core
ifeq ($(UA2F_INSTALL_EBPF),1)
	$(INSTALL_DIR) $(1)/usr/lib/ua2f-rs
	$(INSTALL_DATA) ./files/ua2f-ebpf $(1)/usr/lib/ua2f-rs/ua2f-ebpf
endif
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/iface
	$(INSTALL_CONF) ./files/ua2f_rs.config $(1)/etc/config/ua2f_rs
	$(INSTALL_BIN) ./files/ua2f-rs.init $(1)/etc/init.d/ua2f-rs
	$(INSTALL_BIN) ./files/95-ua2f-rs.hotplug $(1)/etc/hotplug.d/iface/95-ua2f-rs
endef

$(eval $(call BuildPackage,ua2f-rs))
