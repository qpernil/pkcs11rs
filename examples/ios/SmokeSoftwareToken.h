#ifndef PKCS11RS_SMOKE_SOFTWARE_TOKEN_H
#define PKCS11RS_SMOKE_SOFTWARE_TOKEN_H

#include <string.h>
#include <pkcs11rs_ios.h>

#define PKCS11RS_SMOKE_SOFTWARE_SLOT_NAME "iOS PQC smoke"

static inline const char *PKCS11RSSmokeSoftwareSlotName(void) {
    return PKCS11RS_SMOKE_SOFTWARE_SLOT_NAME;
}

static inline CK_BBOOL PKCS11RSSmokeIsConfiguredSoftwareSlot(const CK_SLOT_INFO *slot) {
    static const char description[] = "pkcs11rs software slot: " PKCS11RS_SMOKE_SOFTWARE_SLOT_NAME;
    if ((slot->flags & CKF_HW_SLOT) != 0 ||
        memcmp(slot->slotDescription, description, sizeof(description) - 1) != 0) {
        return CK_FALSE;
    }
    for (size_t index = sizeof(description) - 1; index < sizeof(slot->slotDescription); index++) {
        if (slot->slotDescription[index] != ' ') return CK_FALSE;
    }
    return CK_TRUE;
}

#undef PKCS11RS_SMOKE_SOFTWARE_SLOT_NAME

static inline CK_RV PKCS11RSSmokeLoginSoftwareSession(CK_SESSION_HANDLE session) {
    // The configured in-memory token accepts any well-formed USER PIN.
    CK_UTF8CHAR pin[16];
    CK_RV result = C_GenerateRandom(session, pin, sizeof(pin));
    if (result == CKR_OK) {
        for (size_t i = 0; i < sizeof(pin); i++) {
            pin[i] = (CK_UTF8CHAR)"0123456789abcdef"[pin[i] & 0x0f];
        }
        result = C_Login(session, CKU_USER, pin, sizeof(pin));
    }
    volatile CK_UTF8CHAR *pinBytes = pin;
    for (size_t i = 0; i < sizeof(pin); i++) pinBytes[i] = 0;
    return result;
}

#endif
