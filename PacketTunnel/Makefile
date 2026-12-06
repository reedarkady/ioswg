ARCHS = armv7
TARGET = iphone:clang:latest:9.0

include $(THEOS)/makefiles/common.mk

APPEX_NAME = PacketTunnel
PacketTunnel_FILES = PacketTunnelProvider.m ../core/wg_crypto.c ../core/wg_protocol.c ../core/wg_config.c
PacketTunnel_FRAMEWORKS = Foundation NetworkExtension
PacketTunnel_CFLAGS = -fobjc-arc -std=c99 -O2 -I../core
PacketTunnel_CODESIGN_FLAGS = -Sentitlements.plist

include $(THEOS_MAKE_PATH)/appex.mk
