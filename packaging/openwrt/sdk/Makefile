include $(TOPDIR)/rules.mk

PKG_NAME:=wirehound
PKG_VERSION:=1.0.0
# Stock IPK, APK, and managed feed versions all come from this recipe.
PKG_RELEASE:=15
PKG_LICENSE:=MIT
PKGARCH:=$(ARCH_PACKAGES)

include $(INCLUDE_DIR)/package.mk

define Package/wirehound
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Wirehound local traffic monitor
  EXTRA_DEPENDS:=procd (>=0),netifd (>=0),uci (>=0)
  USERID:=wirehound:wirehound
  CONFLICTS:=wirehound-gl
endef

define Package/wirehound/conffiles
/etc/config/wirehound
endef

# procd may keep running the unlinked executable when its arguments are unchanged.
define Package/wirehound/postinst
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ] && [ "$${PKG_UPGRADE}" = 1 ] && /etc/init.d/wirehound running; then
	/etc/init.d/wirehound restart
fi
endef

define Package/luci-app-wirehound
  SECTION:=luci
  CATEGORY:=LuCI
  TITLE:=Wirehound controls for LuCI
  DEPENDS:=+wirehound
  EXTRA_DEPENDS:=luci-base (>=0)
  PKGARCH:=all
endef

define Package/luci-app-wirehound/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/rpcd reload
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/wirehound/install
	$(CP) ./wirehound/. $(1)/
endef

define Package/luci-app-wirehound/install
	$(CP) ./luci-app-wirehound/. $(1)/
endef

$(eval $(call BuildPackage,wirehound))
$(eval $(call BuildPackage,luci-app-wirehound))
