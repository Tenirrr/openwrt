# SPDX-License-Identifier: Apache-2.0

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for the Siflower SF21 NPU
LUCI_DESCRIPTION:=Status and settings of the NPU (DPNS) of Siflower SF21 SoCs: \
	hardware QoS, DSCP marking and rate limits, configured with offloaded tc \
	qdiscs and flower filters.
LUCI_DEPENDS:=+luci-base +ethtool +tc +kmod-sched-core +kmod-sched-flower \
	+kmod-sched-prio +kmod-sched-ets +kmod-sched-act-police \
	+kmod-sched-act-pedit +kmod-sched
LUCI_PKGARCH:=all

PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=Mateusz Trzesiński <matjss3346@gmail.com>

define Package/luci-app-sf21-npu/conffiles
/etc/config/sf21-npu-qos
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
