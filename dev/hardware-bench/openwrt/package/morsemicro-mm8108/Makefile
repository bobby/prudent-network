# dev/hardware-bench/openwrt/package/morsemicro-mm8108/Makefile
#
# Out-of-tree Morse Micro MM8108 HaLow driver (kmod) for the Gateworks
# GW16167 (USB 2.0 M.2 E-Key card). Builds morse.ko + dot11ah.ko from
# the open-source MorseMicro/morse_driver tree (pinned in pins.env).
#
# Adapted from glassfire/mesh/image/openwrt/package/morsemicro-mm6108.
# Unlike glassfire (which left the driver URL unresolved), the MM8108
# driver IS open-source and kernel-6.6-tested — see the bench README.
#
# !!! Requires a from-source OpenWrt build !!!
# The driver depends on mac80211 S1G patches (ECSA + IBSS/mesh bridge)
# that must be applied to the kernel's mac80211 — OpenWrt ImageBuilder
# ships a prebuilt kmod-mac80211 and cannot patch it. Build via
# build-image.sh --from-source (Stage 3+).

include $(TOPDIR)/rules.mk

PKG_NAME:=morsemicro-mm8108
PKG_VERSION:=$(MORSE_DRIVER_REV)
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=$(MORSE_DRIVER_REPO)
PKG_SOURCE_VERSION:=$(MORSE_DRIVER_REV)

PKG_LICENSE:=GPL-2.0
PKG_MAINTAINER:=Prudent <ops@prudent.rs>

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/kernel.mk

define KernelPackage/$(PKG_NAME)
  SUBMENU:=Wireless Drivers
  TITLE:=Morse Micro MM8108 (Wi-Fi HaLow / 802.11ah)
  DEPENDS:=+kmod-mac80211 +kmod-cfg80211 +kmod-usb-core @TARGET_rockchip_armv8
  FILES:=$(PKG_BUILD_DIR)/morse.ko $(PKG_BUILD_DIR)/dot11ah.ko
  AUTOLOAD:=$(call AutoProbe,dot11ah morse)
endef

define KernelPackage/$(PKG_NAME)/description
  Open-source vendor kernel driver for Morse Micro MM8108 (Gateworks
  GW16167, USB 2.0). 902-928 MHz US ISM, 802.11s mesh + WPA3-SAE via
  mac80211 + the dot11ah 802.11ah<->802.11ac shim. Kernel 6.6-tested.
  Stage 3/4 bench validation required before relying on it.
endef

MAKE_OPTS:= \
    KERNEL_SRC=$(LINUX_DIR) \
    ARCH=$(LINUX_KARCH) \
    CROSS_COMPILE=$(KERNEL_CROSS) \
    M=$(PKG_BUILD_DIR)

define Build/Compile
	$(KERNEL_MAKE) $(MAKE_OPTS) modules
endef

$(eval $(call KernelPackage,$(PKG_NAME)))
