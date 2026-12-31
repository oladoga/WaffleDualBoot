CFG_TEE_TA_LOG_LEVEL ?= 2
BINARY = 8a3f9c20-6b41-4e7a-9c52-010203040506

-include $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk

ifeq ($(wildcard $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk), )
clean:
	@echo 'Note: TA_DEV_KIT_DIR=$(TA_DEV_KIT_DIR) not set or invalid'
endif
