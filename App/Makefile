ARCHS = armv7
TARGET = iphone:clang:latest:9.0

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = WireGuard9
WireGuard9_FILES = main.m AppDelegate.m ViewController.m ../core/wg_config.c
WireGuard9_FRAMEWORKS = UIKit Foundation NetworkExtension
WireGuard9_CFLAGS = -fobjc-arc -std=c99 -O2 -I../core
WireGuard9_CODESIGN_FLAGS = -Sentitlements.plist

include $(THEOS_MAKE_PATH)/application.mk
