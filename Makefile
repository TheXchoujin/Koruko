TARGET = iphone:clang:latest:15.0
ARCHS = arm64
LIBRARY_NAME = kb
kb_FILES = src/hello.m
kb_FRAMEWORKS = Foundation UIKit
include $(THEOS)/makefiles/common.mk
include $(THEOS_MAKE_PATH)/library.mk
