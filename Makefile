include $(TOPDIR)/rules.mk

PKG_NAME:=rtl9617c-pon-control
PKG_VERSION:=0.11.0
PKG_RELEASE:=22
PKG_LICENSE:=GPL-2.0-or-later

RTL9617C_CARGO?=$(firstword $(wildcard $(STAGING_DIR_HOSTPKG)/bin/cargo $(STAGING_DIR_HOST)/bin/cargo $(HOME)/.cargo/bin/cargo) $(shell command -v cargo 2>/dev/null))
RTL9617C_RUSTUP?=$(firstword $(wildcard $(HOME)/.cargo/bin/rustup) $(shell command -v rustup 2>/dev/null))
RTL9617C_CARGO_HOME?=$(if $(DL_DIR),$(DL_DIR)/cargo,$(HOME)/.cargo)
RTL9617C_RUST_TARGET?=$(if $(ARCH),$(ARCH),aarch64)-unknown-linux-musl
RTL9617C_RUST_CPU?=cortex-a53
RTL9617C_RUSTC_SYSROOT:=$(if $(RTL9617C_CARGO),$(shell "$(dir $(RTL9617C_CARGO))rustc" --print sysroot 2>/dev/null))
RTL9617C_HAS_TARGET:=$(wildcard $(RTL9617C_RUSTC_SYSROOT)/lib/rustlib/$(RTL9617C_RUST_TARGET))

# Only pull OpenWrt's rust/host build when explicitly requested
# (RTL9617C_USE_HOST_RUST=1) or when neither a target-ready cargo nor host
# rustup is available (and CONFIG_USE_RUST_TOOLCHAIN is not selected).
ifeq ($(RTL9617C_USE_HOST_RUST),1)
  PKG_BUILD_DEPENDS:=rust/host
else ifneq ($(RTL9617C_USE_HOST_RUST),0)
  ifeq ($(RTL9617C_HAS_TARGET)$(RTL9617C_RUSTUP),)
    ifeq ($(CONFIG_USE_RUST_TOOLCHAIN),)
      PKG_BUILD_DEPENDS:=rust/host
    endif
  endif
endif

include $(INCLUDE_DIR)/package.mk

define Package/rtl9617c-pon-control
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Native Realtek Taurus (RTL9617C/9615C/9607DM) PON identity, EPON OAM & ITU OMCI control
  DEPENDS:=@(TARGET_taurus||TARGET_rtl9617c) +libuci +libgcc +ucode +ucode-mod-fs +ucode-mod-uci
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/. $(PKG_BUILD_DIR)/
	mkdir -p $(PKG_BUILD_DIR)/omci/src
	$(CP) ./omci/Cargo.toml ./omci/Cargo.lock ./omci/LICENSE ./omci/UPSTREAM $(PKG_BUILD_DIR)/omci/
	$(CP) ./omci/src/* $(PKG_BUILD_DIR)/omci/src/
endef

PON_CFLAGS:=-std=gnu11 -Wall -Wextra -Werror -Wshadow -Wformat=2 -Wundef \
	-Wcast-align -Wstrict-prototypes
define Build/Compile
	@test -x "$(RTL9617C_CARGO)" || { \
		echo "ERROR: Rust cargo not found (checked staging_dir, ~/.cargo/bin, PATH); install rustup + $(RTL9617C_RUST_TARGET) or pass RTL9617C_CARGO=... / RTL9617C_USE_HOST_RUST=1" >&2; \
		exit 1; \
	}
	@if [ ! -d "$$("$(dir $(RTL9617C_CARGO))rustc" --print sysroot 2>/dev/null)/lib/rustlib/$(RTL9617C_RUST_TARGET)" ]; then \
		if [ -x "$(RTL9617C_RUSTUP)" ]; then \
			echo "rtl9617c-pon-control: installing Rust target $(RTL9617C_RUST_TARGET) via rustup..." >&2; \
			"$(RTL9617C_RUSTUP)" target add "$(RTL9617C_RUST_TARGET)" || exit 1; \
		else \
			echo "ERROR: Rust stdlib for $(RTL9617C_RUST_TARGET) not found and rustup unavailable; install target or pass RTL9617C_USE_HOST_RUST=1" >&2; \
			exit 1; \
		fi; \
	fi
	mkdir -p "$(RTL9617C_CARGO_HOME)"
	cd $(PKG_BUILD_DIR)/omci && CARGO_HOME="$(RTL9617C_CARGO_HOME)" \
		RUSTC="$(dir $(RTL9617C_CARGO))rustc" \
		RUSTFLAGS="-C target-cpu=$(RTL9617C_RUST_CPU)" $(RTL9617C_CARGO) build --release --locked \
		--target $(RTL9617C_RUST_TARGET)
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) $(PON_CFLAGS) \
		-DPON_FIRMWARE_VERSION='"$(PKG_VERSION)"' \
		$(PKG_BUILD_DIR)/pon-oamd.c $(PKG_BUILD_DIR)/pon-oam.c $(PKG_BUILD_DIR)/pon-backend.c \
		$(PKG_BUILD_DIR)/pon-defaults.c $(PKG_BUILD_DIR)/pon-events.c \
		$(TARGET_LDFLAGS) -luci -o $(PKG_BUILD_DIR)/pon-oamd
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) $(PON_CFLAGS) \
		$(PKG_BUILD_DIR)/pon-identity.c $(PKG_BUILD_DIR)/pon-events.c \
		$(PKG_BUILD_DIR)/pon-sha256.c $(TARGET_LDFLAGS) -luci -o $(PKG_BUILD_DIR)/pon-identity
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) $(PON_CFLAGS) \
		$(PKG_BUILD_DIR)/pon-status.c $(PKG_BUILD_DIR)/pon-events.c $(TARGET_LDFLAGS) -o $(PKG_BUILD_DIR)/pon-status
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) $(PON_CFLAGS) \
		-DPON_FIRMWARE_VERSION='"$(PKG_VERSION)"' \
		$(PKG_BUILD_DIR)/pon-omcid.c $(PKG_BUILD_DIR)/pon-defaults.c $(PKG_BUILD_DIR)/pon-events.c \
		$(PKG_BUILD_DIR)/omci/target/$(RTL9617C_RUST_TARGET)/release/librtl9617c_omci.a \
		$(TARGET_LDFLAGS) -luci -lgcc_s -lpthread -lm -ldl -o $(PKG_BUILD_DIR)/pon-omcid
endef

define Package/rtl9617c-pon-control/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/pon-oamd $(1)/usr/sbin/pon-oamd
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/pon-identity $(1)/usr/sbin/pon-identity
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/pon-omcid $(1)/usr/sbin/pon-omcid
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/pon-status $(1)/usr/sbin/pon-status
	$(INSTALL_DIR) $(1)/usr/share/rtl9617c
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_DATA) ./files/etc/config/pon $(1)/etc/config/pon
	$(INSTALL_BIN) ./files/pon-leds.uc $(1)/usr/share/rtl9617c/pon-leds.uc
	$(INSTALL_DATA) ./omci/UPSTREAM $(1)/usr/share/rtl9617c/omci-UPSTREAM
	$(INSTALL_BIN) ./files/etc/init.d/pon $(1)/etc/init.d/pon
	$(INSTALL_BIN) ./files/etc/init.d/pon-leds $(1)/etc/init.d/pon-leds
	$(INSTALL_BIN) ./files/usr/share/rtl9617c/rename-netdevs.uc $(1)/usr/share/rtl9617c/rename-netdevs.uc
	$(INSTALL_BIN) ./files/etc/uci-defaults/89-rtl9617c-lan-ports $(1)/etc/uci-defaults/89-rtl9617c-lan-ports
	$(INSTALL_BIN) ./files/etc/uci-defaults/90-rtl9617c-pon-mode $(1)/etc/uci-defaults/90-rtl9617c-pon-mode
endef

$(eval $(call BuildPackage,rtl9617c-pon-control))
