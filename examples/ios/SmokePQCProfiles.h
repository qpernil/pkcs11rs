#ifndef PKCS11RS_SMOKE_PQC_PROFILES_H
#define PKCS11RS_SMOKE_PQC_PROFILES_H

#include <CommonCrypto/CommonDigest.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pkcs11rs_ios.h>
#include "SmokeSoftwareToken.h"

typedef struct {
    const char *name;
    const char *idSuffix;
    CK_BYTE idOffset;
    CK_KEY_TYPE keyType;
    CK_MECHANISM_TYPE generation;
    CK_MECHANISM_TYPE operation;
    CK_FLAGS operationFlags;
    CK_ULONG parameterSet;
    CK_ULONG publicKeyBytes;
} PKCS11RSSmokePQCProfile;

static inline const PKCS11RSSmokePQCProfile *PKCS11RSSmokePQCProfiles(size_t *count) {
    // Keep offsets 0–2 for the original persistent smoke keys.
    static const PKCS11RSSmokePQCProfile profiles[] = {
        {"SLH-DSA-SHAKE-128f", "slh-dsa-shake-128f", 13, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHAKE_128F, 32},
        {"SLH-DSA-SHA2-128f", "slh-dsa-sha2-128f", 14, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHA2_128F, 32},
        {"SLH-DSA-SHA2-128s", "slh-dsa-sha2-128s", 15, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHA2_128S, 32},
        {"SLH-DSA-SHAKE-128s", "slh-dsa-shake-128s", 16, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHAKE_128S, 32},
        {"SLH-DSA-SHA2-192f", "slh-dsa-sha2-192f", 17, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHA2_192F, 48},
        {"SLH-DSA-SHA2-192s", "slh-dsa-sha2-192s", 18, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHA2_192S, 48},
        {"SLH-DSA-SHAKE-192f", "slh-dsa-shake-192f", 19, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHAKE_192F, 48},
        {"SLH-DSA-SHAKE-192s", "slh-dsa-shake-192s", 20, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHAKE_192S, 48},
        {"SLH-DSA-SHA2-256f", "slh-dsa-sha2-256f", 21, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHA2_256F, 64},
        {"SLH-DSA-SHA2-256s", "slh-dsa-sha2-256s", 22, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHA2_256S, 64},
        {"SLH-DSA-SHAKE-256f", "slh-dsa-shake-256f", 23, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHAKE_256F, 64},
        {"SLH-DSA-SHAKE-256s", "slh-dsa-shake-256s", 24, CKK_SLH_DSA,
         CKM_SLH_DSA_KEY_PAIR_GEN, CKM_SLH_DSA, CKF_SIGN | CKF_VERIFY,
         CKP_SLH_DSA_SHAKE_256S, 64},
        {"ML-DSA-44", "ml-dsa-44", 3, CKK_ML_DSA, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA,
         CKF_SIGN | CKF_VERIFY, CKP_ML_DSA_44, 1312},
        {"ML-DSA-65", "ml-dsa-65", 4, CKK_ML_DSA, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA,
         CKF_SIGN | CKF_VERIFY, CKP_ML_DSA_65, 1952},
        {"ML-DSA-87", "ml-dsa-87", 0, CKK_ML_DSA, CKM_ML_DSA_KEY_PAIR_GEN, CKM_ML_DSA,
         CKF_SIGN | CKF_VERIFY, CKP_ML_DSA_87, 2592},
        {"ML-DSA-44/P-256", "mldsa44-p256", 9, CKK_PKCS11RS_MLDSA44_P256,
         CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN, CKM_PKCS11RS_MLDSA44_P256,
         CKF_SIGN | CKF_VERIFY, 0, 1377},
        {"ML-DSA-65/P-384", "mldsa65-p384", 10, CKK_PKCS11RS_MLDSA65_P384,
         CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN, CKM_PKCS11RS_MLDSA65_P384,
         CKF_SIGN | CKF_VERIFY, 0, 2049},
        {"ML-DSA-87/P-384", "mldsa87-p384", 11, CKK_PKCS11RS_MLDSA87_P384,
         CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN, CKM_PKCS11RS_MLDSA87_P384,
         CKF_SIGN | CKF_VERIFY, 0, 2689},
        {"ML-DSA-44/Ed25519", "mldsa44-ed25519", 12, CKK_PKCS11RS_MLDSA44_ED25519,
         CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN, CKM_PKCS11RS_MLDSA44_ED25519,
         CKF_SIGN | CKF_VERIFY, 0, 1344},
        {"ML-KEM-512", "ml-kem-512", 5, CKK_ML_KEM, CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM,
         CKF_ENCAPSULATE | CKF_DECAPSULATE, CKP_ML_KEM_512, 800},
        {"ML-KEM-768", "ml-kem-768", 6, CKK_ML_KEM, CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM,
         CKF_ENCAPSULATE | CKF_DECAPSULATE, CKP_ML_KEM_768, 1184},
        {"ML-KEM-1024", "ml-kem-1024", 1, CKK_ML_KEM, CKM_ML_KEM_KEY_PAIR_GEN, CKM_ML_KEM,
         CKF_ENCAPSULATE | CKF_DECAPSULATE, CKP_ML_KEM_1024, 1568},
        {"MLKEM768-P256", "mlkem768-p256", 7, CKK_PKCS11RS_MLKEM768_P256,
         CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN, CKM_PKCS11RS_MLKEM768_P256,
         CKF_ENCAPSULATE | CKF_DECAPSULATE, 0, 1249},
        {"MLKEM768-X25519", "mlkem768-x25519", 2, CKK_PKCS11RS_MLKEM768_X25519,
         CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN, CKM_PKCS11RS_MLKEM768_X25519,
         CKF_ENCAPSULATE | CKF_DECAPSULATE, 0, 1216},
        {"MLKEM1024-P384", "mlkem1024-p384", 8, CKK_PKCS11RS_MLKEM1024_P384,
         CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN, CKM_PKCS11RS_MLKEM1024_P384,
         CKF_ENCAPSULATE | CKF_DECAPSULATE, 0, 1665},
    };
    *count = sizeof(profiles) / sizeof(profiles[0]);
    return profiles;
}

static inline const CK_MECHANISM_TYPE *PKCS11RSSmokePQCOperations(
    const PKCS11RSSmokePQCProfile *profile, size_t *count
) {
#define PKCS11RS_SMOKE_SIGNATURE_OPERATIONS(family) \
    CKM_##family, CKM_HASH_##family, \
    CKM_HASH_##family##_SHA224, CKM_HASH_##family##_SHA256, \
    CKM_HASH_##family##_SHA384, CKM_HASH_##family##_SHA512, \
    CKM_HASH_##family##_SHA3_224, CKM_HASH_##family##_SHA3_256, \
    CKM_HASH_##family##_SHA3_384, CKM_HASH_##family##_SHA3_512, \
    CKM_HASH_##family##_SHAKE128, CKM_HASH_##family##_SHAKE256

    static const CK_MECHANISM_TYPE mlDsa[] = {PKCS11RS_SMOKE_SIGNATURE_OPERATIONS(ML_DSA)};
    static const CK_MECHANISM_TYPE slhDsa[] = {PKCS11RS_SMOKE_SIGNATURE_OPERATIONS(SLH_DSA)};
#undef PKCS11RS_SMOKE_SIGNATURE_OPERATIONS

    switch (profile->keyType) {
        case CKK_ML_DSA:
            *count = sizeof(mlDsa) / sizeof(mlDsa[0]);
            return mlDsa;
        case CKK_SLH_DSA:
            *count = sizeof(slhDsa) / sizeof(slhDsa[0]);
            return slhDsa;
        default:
            *count = 1;
            return &profile->operation;
    }
}

static inline const char *PKCS11RSSmokePQCFamily(PKCS11RSSmokePQCProfile profile) {
    switch (profile.keyType) {
        case CKK_ML_DSA:
            return "ML-DSA";
        case CKK_SLH_DSA:
            return "SLH-DSA";
        case CKK_PKCS11RS_MLDSA44_P256:
        case CKK_PKCS11RS_MLDSA65_P384:
        case CKK_PKCS11RS_MLDSA87_P384:
        case CKK_PKCS11RS_MLDSA44_ED25519:
            return "Composite ML-DSA";
        case CKK_ML_KEM:
            return "ML-KEM";
        case CKK_PKCS11RS_MLKEM768_P256:
        case CKK_PKCS11RS_MLKEM768_X25519:
        case CKK_PKCS11RS_MLKEM1024_P384:
            return "Hybrid ML-KEM";
        default:
            return profile.name;
    }
}

typedef struct {
    CK_RV result;
    const char *operation;
    CK_ULONG signatureLength;
    double signMilliseconds;
    double verifyMilliseconds;
} PKCS11RSSmokeSignatureResult;

static inline PKCS11RSSmokeSignatureResult PKCS11RSSmokeSignAndVerify(
    CK_SESSION_HANDLE session, CK_OBJECT_HANDLE publicKey, CK_OBJECT_HANDLE privateKey,
    CK_MECHANISM_TYPE type
) {
    // Repeat one small block to exercise a message larger than 1 MiB.
    // Verification feeds the same bytes in twice as many half-size updates.
    static const char text[] = "pkcs11rs iOS PQC smoke";
    enum { textLength = sizeof(text) - 1, blocks = 256 };
    CK_BYTE block[256 * textLength];
    for (size_t i = 0; i < sizeof(block); i += textLength) {
        memcpy(block + i, text, textLength);
    }

    // The two generic prehash mechanisms take a single caller-supplied digest.
    const CK_BBOOL digestOnly = type == CKM_HASH_ML_DSA || type == CKM_HASH_SLH_DSA;
    CK_BYTE digest[CC_SHA256_DIGEST_LENGTH];
    CK_MECHANISM mechanism = {type, NULL_PTR, 0};
    CK_HASH_SIGN_ADDITIONAL_CONTEXT prehash = {CKH_HEDGE_PREFERRED, NULL_PTR, 0, CKM_SHA256};
    if (digestOnly) {
        CC_SHA256_CTX hash;
        CC_SHA256_Init(&hash);
        for (size_t i = 0; i < blocks; ++i) {
            CC_SHA256_Update(&hash, block, sizeof(block));
        }
        CC_SHA256_Final(digest, &hash);
        mechanism.pParameter = &prehash;
        mechanism.ulParameterLen = sizeof(prehash);
    }

    PKCS11RSSmokeSignatureResult smoke = {0};
    uint64_t start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    smoke.operation = "C_SignInit";
    smoke.result = C_SignInit(session, &mechanism, privateKey);
    if (smoke.result != CKR_OK) return smoke;

    if (digestOnly) {
        smoke.operation = "C_Sign(size)";
        smoke.result = C_Sign(session, digest, sizeof(digest), NULL_PTR, &smoke.signatureLength);
    } else {
        smoke.operation = "C_SignUpdate";
        for (size_t i = 0; i < blocks; ++i) {
            smoke.result = C_SignUpdate(session, block, sizeof(block));
            if (smoke.result != CKR_OK) return smoke;
        }
        smoke.operation = "C_SignFinal(size)";
        smoke.result = C_SignFinal(session, NULL_PTR, &smoke.signatureLength);
    }
    if (smoke.result != CKR_OK) return smoke;
    CK_ULONG capacity = smoke.signatureLength;
    CK_BYTE_PTR signature = capacity == 0 ? NULL_PTR : malloc(capacity);
    if (signature == NULL_PTR) {
        smoke.result = capacity == 0 ? CKR_SIGNATURE_LEN_RANGE : CKR_HOST_MEMORY;
        return smoke;
    }

    smoke.operation = digestOnly ? "C_Sign" : "C_SignFinal";
    smoke.result = digestOnly
        ? C_Sign(session, digest, sizeof(digest), signature, &smoke.signatureLength)
        : C_SignFinal(session, signature, &smoke.signatureLength);
    smoke.signMilliseconds = (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start) / 1e6;
    if (smoke.result == CKR_OK && (smoke.signatureLength == 0 || smoke.signatureLength > capacity)) {
        smoke.result = CKR_SIGNATURE_LEN_RANGE;
    }
    if (smoke.result != CKR_OK) {
        free(signature);
        return smoke;
    }

    start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    if (type == CKM_SLH_DSA) {
        // Pure SLH-DSA needs the signature before the first verification update.
        smoke.operation = "C_VerifySignatureInit";
        smoke.result = C_VerifySignatureInit(session, &mechanism, publicKey, signature,
                                             smoke.signatureLength);
        if (smoke.result != CKR_OK) goto cleanup;
        smoke.operation = "C_VerifySignatureUpdate";
        for (size_t i = 0; i < 2 * blocks; ++i) {
            smoke.result = C_VerifySignatureUpdate(session, block, sizeof(block) / 2);
            if (smoke.result != CKR_OK) goto cleanup;
        }
        smoke.operation = "C_VerifySignatureFinal";
        smoke.result = C_VerifySignatureFinal(session);
    } else {
        smoke.operation = "C_VerifyInit";
        smoke.result = C_VerifyInit(session, &mechanism, publicKey);
        if (smoke.result != CKR_OK) goto cleanup;
        if (digestOnly) {
            smoke.operation = "C_Verify";
            smoke.result = C_Verify(session, digest, sizeof(digest), signature, smoke.signatureLength);
        } else {
            smoke.operation = "C_VerifyUpdate";
            for (size_t i = 0; i < 2 * blocks; ++i) {
                smoke.result = C_VerifyUpdate(session, block, sizeof(block) / 2);
                if (smoke.result != CKR_OK) goto cleanup;
            }
            smoke.operation = "C_VerifyFinal";
            smoke.result = C_VerifyFinal(session, signature, smoke.signatureLength);
        }
    }
cleanup:
    smoke.verifyMilliseconds = (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start) / 1e6;
    free(signature);
    return smoke;
}

#endif
