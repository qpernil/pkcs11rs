//! PKCS #11 context, hedging and prehash parameters shared by PQC signatures.

use crate::*;
use software_key_core::post_quantum::{SignaturePrehash, SignatureRandomization};

impl PqcSignatureParameters {
    pub(super) fn randomization(&self) -> SignatureRandomization {
        match self.hedge_variant {
            x if x == CKH_DETERMINISTIC_REQUIRED as CK_HEDGE_TYPE => {
                SignatureRandomization::Deterministic
            }
            x if x == CKH_HEDGE_REQUIRED as CK_HEDGE_TYPE => SignatureRandomization::Randomized,
            _ => SignatureRandomization::HedgePreferred,
        }
    }
}

pub(super) fn module_prehash(mechanism: CK_MECHANISM_TYPE) -> Option<SignaturePrehash> {
    ml_dsa_module_prehash(mechanism)
        .or_else(|| crate::slh_dsa_mechanisms::module_prehash(mechanism))
}

pub(super) fn parameters(
    mechanism: &CK_MECHANISM,
    verifying: bool,
) -> Result<Option<PqcSignatureParameters>, Error> {
    if mechanism.mechanism == CKM_HASH_ML_DSA as CK_MECHANISM_TYPE
        || mechanism.mechanism == CKM_HASH_SLH_DSA as CK_MECHANISM_TYPE
        || module_prehash(mechanism.mechanism).is_some()
    {
        return prehash_parameters(mechanism, verifying).map(Some);
    }
    if mechanism.mechanism != CKM_ML_DSA as CK_MECHANISM_TYPE
        && mechanism.mechanism != CKM_SLH_DSA as CK_MECHANISM_TYPE
        && composite_ml_dsa_mechanism(mechanism.mechanism).is_none()
    {
        return Ok(None);
    }
    context_parameters(mechanism, verifying).map(Some)
}

fn context_parameters(
    mechanism: &CK_MECHANISM,
    verifying: bool,
) -> Result<PqcSignatureParameters, Error> {
    if mechanism.pParameter.is_null() && mechanism.ulParameterLen == 0 {
        return Ok(PqcSignatureParameters {
            prehash: None,
            hedge_variant: CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE,
            context: Vec::new(),
        });
    }
    if mechanism.pParameter.is_null()
        || mechanism.ulParameterLen as usize != std::mem::size_of::<CK_SIGN_ADDITIONAL_CONTEXT>()
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: The mechanism selects this parameter layout. The caller keeps the checked block
    // live and immutable.
    let parameters = unsafe {
        _as_ref(mechanism.pParameter.cast::<CK_SIGN_ADDITIONAL_CONTEXT>())
            .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?
    };
    parse_context(parameters, verifying)
}

fn parse_context(
    parameters: &CK_SIGN_ADDITIONAL_CONTEXT,
    verifying: bool,
) -> Result<PqcSignatureParameters, Error> {
    if (!verifying
        && !matches!(
            parameters.hedgeVariant,
            x if x == CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE
                || x == CKH_HEDGE_REQUIRED as CK_HEDGE_TYPE
                || x == CKH_DETERMINISTIC_REQUIRED as CK_HEDGE_TYPE
        ))
        || parameters.ulContextLen > 255
        || (parameters.pContext.is_null() && parameters.ulContextLen != 0)
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: The caller keeps parameters.pContext readable for its declared length until this
    // operation returns.
    let context = unsafe {
        from_raw_parts(parameters.pContext, parameters.ulContextLen as usize)
            .map_err(|_| Error::from(CKR_MECHANISM_PARAM_INVALID))?
            .to_vec()
    };
    Ok(PqcSignatureParameters {
        prehash: None,
        hedge_variant: if verifying {
            CKH_HEDGE_PREFERRED as _
        } else {
            parameters.hedgeVariant
        },
        context,
    })
}

fn prehash_parameters(
    mechanism: &CK_MECHANISM,
    verifying: bool,
) -> Result<PqcSignatureParameters, Error> {
    if let Some(hash) = module_prehash(mechanism.mechanism) {
        let mut parameters = context_parameters(mechanism, verifying)?;
        parameters.prehash = Some(hash);
        return Ok(parameters);
    }
    if mechanism.pParameter.is_null()
        || mechanism.ulParameterLen as usize
            != std::mem::size_of::<CK_HASH_SIGN_ADDITIONAL_CONTEXT>()
    {
        return Err(CKR_MECHANISM_PARAM_INVALID.into());
    }
    // SAFETY: The mechanism selects this parameter layout. The caller keeps the checked block
    // live and immutable.
    let p = unsafe {
        _as_ref(
            mechanism
                .pParameter
                .cast::<CK_HASH_SIGN_ADDITIONAL_CONTEXT>(),
        )
    }?;
    let id = match p.hash {
        x if x == CKM_SHA224 as CK_MECHANISM_TYPE => 4,
        x if x == CKM_SHA256 as CK_MECHANISM_TYPE => 1,
        x if x == CKM_SHA384 as CK_MECHANISM_TYPE => 2,
        x if x == CKM_SHA512 as CK_MECHANISM_TYPE => 3,
        x if x == CKM_SHA3_224 as CK_MECHANISM_TYPE => 7,
        x if x == CKM_SHA3_256 as CK_MECHANISM_TYPE => 8,
        x if x == CKM_SHA3_384 as CK_MECHANISM_TYPE => 9,
        x if x == CKM_SHA3_512 as CK_MECHANISM_TYPE => 10,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID.into()),
    };
    let context = CK_SIGN_ADDITIONAL_CONTEXT {
        hedgeVariant: p.hedgeVariant,
        pContext: p.pContext,
        ulContextLen: p.ulContextLen,
    };
    let mut parameters = parse_context(&context, verifying)?;
    parameters.prehash = SignaturePrehash::from_id(id);
    Ok(parameters)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_hash_ml_dsa_uses_optional_context_parameters() {
        for mechanism_type in HASH_ML_DSA_MECHANISMS {
            let mut mechanism = CK_MECHANISM {
                mechanism: mechanism_type,
                pParameter: std::ptr::null_mut(),
                ulParameterLen: 0,
            };
            let parsed = parameters(&mechanism, false).unwrap().unwrap();
            assert!(parsed.context.is_empty());
            assert_eq!(parsed.hedge_variant, CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE);
            assert!(parsed.prehash.is_some());
            let mut context = [0; 256];
            let mut additional = CK_SIGN_ADDITIONAL_CONTEXT {
                hedgeVariant: CK_ULONG::MAX,
                pContext: context.as_mut_ptr(),
                ulContextLen: 255,
            };
            mechanism.pParameter = (&mut additional as *mut CK_SIGN_ADDITIONAL_CONTEXT).cast();
            mechanism.ulParameterLen = std::mem::size_of_val(&additional) as _;
            assert!(parameters(&mechanism, false).is_err());
            assert_eq!(
                parameters(&mechanism, true).unwrap().unwrap().context.len(),
                255
            );
            additional.ulContextLen = 256;
            assert_eq!(additional.ulContextLen, 256);
            assert!(parameters(&mechanism, true).is_err());
            // Generic prehash parameters have a different layout.
            mechanism.ulParameterLen = std::mem::size_of::<CK_HASH_SIGN_ADDITIONAL_CONTEXT>() as _;
            assert!(parameters(&mechanism, true).is_err());
        }
    }

    #[test]
    fn hash_ml_dsa_parameters_require_hash_and_bound_context() {
        let mut context = [0x61; 256];
        let mut additional = CK_HASH_SIGN_ADDITIONAL_CONTEXT {
            hedgeVariant: CKH_DETERMINISTIC_REQUIRED as _,
            pContext: context.as_mut_ptr(),
            ulContextLen: 0,
            hash: CKM_SHA256 as _,
        };
        let mut mechanism = CK_MECHANISM {
            mechanism: CKM_HASH_ML_DSA as _,
            pParameter: std::ptr::null_mut(),
            ulParameterLen: 0,
        };
        assert!(parameters(&mechanism, false).is_err());
        mechanism.pParameter = (&mut additional as *mut CK_HASH_SIGN_ADDITIONAL_CONTEXT).cast();
        mechanism.ulParameterLen = std::mem::size_of_val(&additional) as _;
        for length in [0, 255] {
            additional.ulContextLen = length;
            assert_eq!(additional.ulContextLen, length);
            assert_eq!(
                parameters(&mechanism, false)
                    .unwrap()
                    .unwrap()
                    .context
                    .len(),
                length as usize
            );
        }
        additional.ulContextLen = 256;
        assert_eq!(additional.ulContextLen, 256);
        assert!(parameters(&mechanism, false).is_err());
        additional.ulContextLen = 0;
        additional.pContext = std::ptr::null_mut();
        assert!(additional.pContext.is_null());
        assert!(
            parameters(&mechanism, false)
                .unwrap()
                .unwrap()
                .context
                .is_empty()
        );
        additional.hedgeVariant = CK_ULONG::MAX;
        assert_eq!(additional.hedgeVariant, CK_ULONG::MAX);
        assert!(parameters(&mechanism, false).is_err());
        assert!(parameters(&mechanism, true).is_ok());
        mechanism.ulParameterLen -= 1;
        assert!(parameters(&mechanism, true).is_err());
    }
}
