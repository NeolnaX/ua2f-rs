# SPDX-License-Identifier: MIT

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-ua2f-rs
PKG_VERSION:=0.1.1
PKG_RELEASE:=3

LUCI_TITLE:=LuCI support for UA2F-RS
LUCI_DEPENDS:=+luci-base +ua2f-rs
LUCI_PKGARCH:=all

PKG_LICENSE:=MIT
PKG_MAINTAINER:=NeolnaX

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
