ARCHS := arm64
TARGET := iphone:clang:16.5:14.0

DEBUG = 0
FINALPACKAGE = 1
FOR_RELEASE = 1

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = DiagHook

DiagHook_FILES = DiagHook.mm

DiagHook_CFLAGS = -fobjc-arc -fexceptions -Wno-deprecated-declarations -Wno-unused-function
DiagHook_OBJCCFLAGS = -fobjc-arc -fexceptions

DiagHook_FRAMEWORKS = Foundation UIKit
DiagHook_LIBRARIES = objc
DiagHook_LDFLAGS = -undefined dynamic_lookup

include $(THEOS_MAKE_PATH)/tweak.mk
