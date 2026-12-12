use crate::device::DeviceContext;
use crate::*;

#[derive(Debug)]
pub(crate) struct PivSlot {
    pub(crate) connector: Rc<dyn Connector>,
    pub(crate) device: Arc<DeviceContext>,
    pub(crate) application_aid: Vec<u8>,
    pub(crate) slot_description: Option<String>,
    pub(crate) version: piv::Version,
    pub(crate) serial: String,
    pub(crate) keys: Vec<PivKey>,
    pub(crate) certificates: Vec<PivCertificate>,
    pub(crate) data_objects: Vec<PivDataObject>,
}

#[derive(Clone, Debug)]
pub(crate) struct PivKey {
    pub(crate) slot: piv::Slot,
    pub(crate) algorithm: piv::Algorithm,
    pub(crate) public_key: PivPublicKey,
    pub(crate) attestation: SharedLazyBytes,
    pub(crate) pin_policy: u8,
    pub(crate) touch_policy: u8,
    pub(crate) origin: u8,
}

#[derive(Clone, Debug)]
pub(crate) struct PivCertificate {
    pub(crate) slot: piv::Slot,
    pub(crate) algorithm: piv::Algorithm,
    pub(crate) value: Vec<u8>,
    pub(crate) attestation: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct PivDataObject {
    pub(crate) object_id: u32,
    pub(crate) value: Vec<u8>,
}

#[derive(Clone, Debug)]
pub(crate) enum PivPublicKey {
    Rsa(RsaPublicKey),
    Ec(Vec<u8>),
    Raw(Vec<u8>),
}

impl PivPublicKey {
    pub(crate) fn key_type(&self, algorithm: piv::Algorithm) -> CK_KEY_TYPE {
        match algorithm {
            piv::Algorithm::Rsa1024
            | piv::Algorithm::Rsa2048
            | piv::Algorithm::Rsa3072
            | piv::Algorithm::Rsa4096 => CKK_RSA as CK_KEY_TYPE,
            piv::Algorithm::Ed25519 => CKK_EC_EDWARDS as CK_KEY_TYPE,
            piv::Algorithm::X25519 => CKK_EC_MONTGOMERY as CK_KEY_TYPE,
            piv::Algorithm::EccP256 | piv::Algorithm::EccP384 => CKK_EC as CK_KEY_TYPE,
            piv::Algorithm::MlDsa44 | piv::Algorithm::MlDsa65 | piv::Algorithm::MlDsa87 => {
                CKK_ML_DSA as CK_KEY_TYPE
            }
            piv::Algorithm::MlKem512 | piv::Algorithm::MlKem768 | piv::Algorithm::MlKem1024 => {
                CKK_ML_KEM as CK_KEY_TYPE
            }
            piv::Algorithm::CompositeMlDsa44P256 => crate::CKK_PKCS11RS_MLDSA44_P256,
            piv::Algorithm::CompositeMlDsa65P384 => crate::CKK_PKCS11RS_MLDSA65_P384,
            piv::Algorithm::CompositeMlDsa87P384 => crate::CKK_PKCS11RS_MLDSA87_P384,
            piv::Algorithm::CompositeMlDsa44Ed25519 => crate::CKK_PKCS11RS_MLDSA44_ED25519,
            piv::Algorithm::HybridMlKem768P256 => CKK_PKCS11RS_MLKEM768_P256,
            piv::Algorithm::HybridMlKem768X25519 => CKK_PKCS11RS_MLKEM768_X25519,
            piv::Algorithm::HybridMlKem1024P384 => CKK_PKCS11RS_MLKEM1024_P384,
        }
    }
}

pub(crate) fn piv_pq_parameter_set(algorithm: piv::Algorithm) -> Option<CK_ULONG> {
    match algorithm {
        piv::Algorithm::MlDsa44 | piv::Algorithm::MlKem512 => Some(1),
        piv::Algorithm::MlDsa65 | piv::Algorithm::MlKem768 => Some(2),
        piv::Algorithm::MlDsa87 | piv::Algorithm::MlKem1024 => Some(3),
        _ => None,
    }
}

fn piv_pq_public_key_length(algorithm: piv::Algorithm) -> Option<usize> {
    use software_key_core::post_quantum::{MlDsaParameterSet as Dsa, MlKemParameterSet as Kem};
    Some(match algorithm {
        piv::Algorithm::MlDsa44 => Dsa::MlDsa44.public_key_length(),
        piv::Algorithm::MlDsa65 => Dsa::MlDsa65.public_key_length(),
        piv::Algorithm::MlDsa87 => Dsa::MlDsa87.public_key_length(),
        piv::Algorithm::MlKem512 => Kem::MlKem512.public_key_length(),
        piv::Algorithm::MlKem768 => Kem::MlKem768.public_key_length(),
        piv::Algorithm::MlKem1024 => Kem::MlKem1024.public_key_length(),
        piv::Algorithm::CompositeMlDsa44P256 => {
            CompositeMlDsaConstruction::MlDsa44P256.public_key_length()
        }
        piv::Algorithm::CompositeMlDsa65P384 => {
            CompositeMlDsaConstruction::MlDsa65P384.public_key_length()
        }
        piv::Algorithm::CompositeMlDsa87P384 => {
            CompositeMlDsaConstruction::MlDsa87P384.public_key_length()
        }
        piv::Algorithm::CompositeMlDsa44Ed25519 => {
            CompositeMlDsaConstruction::MlDsa44Ed25519.public_key_length()
        }
        piv::Algorithm::HybridMlKem768P256 => {
            HybridKemConstruction::MlKem768P256.public_key_length()
        }
        piv::Algorithm::HybridMlKem768X25519 => {
            HybridKemConstruction::MlKem768X25519.public_key_length()
        }
        piv::Algorithm::HybridMlKem1024P384 => {
            HybridKemConstruction::MlKem1024P384.public_key_length()
        }
        _ => return None,
    })
}

pub(crate) fn piv_key_fingerprint(key: &PivKey) -> Result<String, Error> {
    let mut encoded = vec![key.algorithm as u8];
    match &key.public_key {
        PivPublicKey::Rsa(public_key) => {
            encoded.extend(public_key.n().to_be_bytes_trimmed_vartime().into_vec());
            encoded.extend(public_key.e().to_be_bytes_trimmed_vartime().into_vec());
        }
        PivPublicKey::Ec(public_key) | PivPublicKey::Raw(public_key) => {
            encoded.extend_from_slice(public_key);
        }
    }
    native_object_fingerprint(&encoded)
}

pub(crate) fn piv_ec_parameters(algorithm: piv::Algorithm) -> Option<&'static [u8]> {
    match algorithm {
        piv::Algorithm::EccP256 => {
            Some(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])
        }
        piv::Algorithm::EccP384 => Some(&[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]),
        piv::Algorithm::Ed25519 => Some(&[
            0x13, 0x0c, 0x65, 0x64, 0x77, 0x61, 0x72, 0x64, 0x73, 0x32, 0x35, 0x35, 0x31, 0x39,
        ]),
        piv::Algorithm::X25519 => Some(&[
            0x13, 0x0a, 0x63, 0x75, 0x72, 0x76, 0x65, 0x32, 0x35, 0x35, 0x31, 0x39,
        ]),
        _ => None,
    }
}

pub(crate) fn piv_algorithm_supported(
    version: piv::Version,
    algorithm: piv::Algorithm,
    virtual_pqc: bool,
) -> bool {
    if piv_composite_ml_dsa(algorithm).is_some()
        || piv_pq_parameter_set(algorithm).is_some()
        || matches!(
            algorithm,
            piv::Algorithm::HybridMlKem768P256
                | piv::Algorithm::HybridMlKem768X25519
                | piv::Algorithm::HybridMlKem1024P384
        )
    {
        return virtual_pqc;
    }
    !matches!(
        algorithm,
        piv::Algorithm::Rsa3072
            | piv::Algorithm::Rsa4096
            | piv::Algorithm::Ed25519
            | piv::Algorithm::X25519
    ) || (version.major, version.minor) >= (5, 7)
}

pub(crate) fn piv_effective_pin_policy(slot: piv::Slot, policy: u8) -> u8 {
    if policy != 0 {
        return policy;
    }
    match slot {
        piv::Slot::Signature => 3,
        piv::Slot::CardAuthentication => 1,
        _ => 2,
    }
}

pub(crate) fn piv_policy_requires_login(slot: piv::Slot, policy: u8) -> bool {
    piv_effective_pin_policy(slot, policy) != 1
}

fn observe_piv_authentication_result<T>(
    connector: &dyn Connector,
    role: LoginRole,
    result: Result<T, Error>,
) -> Result<T, Error> {
    if matches!(
        &result,
        Err(Error::Generic(rv)) if *rv == CKR_USER_NOT_LOGGED_IN as CK_RV
    ) {
        let connector_role = match role {
            LoginRole::User => CcidLoginState::User,
            LoginRole::So => CcidLoginState::So,
        };
        if connector.ccid_login_state() == Some(connector_role) {
            let _ = connector.set_ccid_login_state(CcidLoginState::Public);
            tracing::debug!(
                target: "pkcs11rs::auth",
                component = "piv",
                ?role,
                "PIV authentication failure cleared the selected-applet login guard"
            );
        }
    }
    result
}

pub(crate) fn piv_slot_label(slot: piv::Slot, certificate: bool, attestation: bool) -> String {
    let kind = if attestation {
        "Attestation certificate"
    } else if certificate {
        "Certificate"
    } else {
        "PIV slot"
    };
    format!("{kind} {:02X}", slot as u8)
}

pub(crate) fn piv_public_key_from_metadata(
    algorithm: piv::Algorithm,
    metadata: MetadataPublicKey,
) -> Result<PivPublicKey, Error> {
    match (algorithm, metadata) {
        (
            piv::Algorithm::Rsa1024
            | piv::Algorithm::Rsa2048
            | piv::Algorithm::Rsa3072
            | piv::Algorithm::Rsa4096,
            MetadataPublicKey::Rsa { modulus, exponent },
        ) => {
            let public_key = RsaPublicKey::new(
                rsa::BoxedUint::from_be_slice_vartime(&modulus),
                rsa::BoxedUint::from_be_slice_vartime(&exponent),
            )
            .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            if public_key.size() != algorithm.rsa_input_length().unwrap_or_default() {
                return Err(CKR_DEVICE_ERROR.into());
            }
            Ok(PivPublicKey::Rsa(public_key))
        }
        (piv::Algorithm::EccP256 | piv::Algorithm::EccP384, MetadataPublicKey::Ec(point)) => {
            let coordinate_length = piv_ec_coordinate_length(algorithm).unwrap_or_default();
            if point.len() != coordinate_length * 2 + 1 || point[0] != 0x04 {
                return Err(CKR_DATA_INVALID.into());
            }
            Ok(PivPublicKey::Ec(point[1..].to_vec()))
        }
        (piv::Algorithm::Ed25519 | piv::Algorithm::X25519, MetadataPublicKey::Raw(key)) => {
            if key.len() != 32 {
                return Err(CKR_DATA_INVALID.into());
            }
            Ok(PivPublicKey::Raw(key))
        }
        (algorithm, MetadataPublicKey::Raw(key))
            if piv_pq_public_key_length(algorithm) == Some(key.len()) =>
        {
            Ok(PivPublicKey::Raw(key))
        }
        _ => Err(CKR_DATA_INVALID.into()),
    }
}

pub(crate) fn piv_algorithm_from_certificate(certificate: &[u8]) -> Option<piv::Algorithm> {
    use rsa::pkcs1::DecodeRsaPublicKey;

    let (algorithm, parameters, key) =
        crate::certificate_chain::public_key_parts(certificate).ok()?;
    match algorithm.to_string().as_str() {
        "1.2.840.113549.1.1.1" => match RsaPublicKey::from_pkcs1_der(&key).ok()?.size() {
            128 => Some(piv::Algorithm::Rsa1024),
            256 => Some(piv::Algorithm::Rsa2048),
            384 => Some(piv::Algorithm::Rsa3072),
            512 => Some(piv::Algorithm::Rsa4096),
            _ => None,
        },
        "1.2.840.10045.2.1" => match parameters?.to_string().as_str() {
            "1.2.840.10045.3.1.7" => Some(piv::Algorithm::EccP256),
            "1.3.132.0.34" => Some(piv::Algorithm::EccP384),
            _ => None,
        },
        "1.3.101.112" => Some(piv::Algorithm::Ed25519),
        "1.3.101.110" => Some(piv::Algorithm::X25519),
        "2.16.840.1.101.3.4.3.17" => Some(piv::Algorithm::MlDsa44),
        "2.16.840.1.101.3.4.3.18" => Some(piv::Algorithm::MlDsa65),
        "2.16.840.1.101.3.4.3.19" => Some(piv::Algorithm::MlDsa87),
        "2.16.840.1.101.3.4.4.1" => Some(piv::Algorithm::MlKem512),
        "2.16.840.1.101.3.4.4.2" => Some(piv::Algorithm::MlKem768),
        "2.16.840.1.101.3.4.4.3" => Some(piv::Algorithm::MlKem1024),
        "1.3.6.1.5.5.7.6.40" => Some(piv::Algorithm::CompositeMlDsa44P256),
        "1.3.6.1.5.5.7.6.46" => Some(piv::Algorithm::CompositeMlDsa65P384),
        "1.3.6.1.5.5.7.6.49" => Some(piv::Algorithm::CompositeMlDsa87P384),
        "1.3.6.1.5.5.7.6.39" => Some(piv::Algorithm::CompositeMlDsa44Ed25519),
        "1.3.6.1.4.1.41482.11.1" => Some(piv::Algorithm::HybridMlKem768P256),
        "1.3.6.1.4.1.41482.11.2" => Some(piv::Algorithm::HybridMlKem768X25519),
        "1.3.6.1.4.1.41482.11.3" => Some(piv::Algorithm::HybridMlKem1024P384),
        _ => None,
    }
}

pub(crate) fn piv_public_key_from_certificate(
    algorithm: piv::Algorithm,
    certificate_der: &[u8],
) -> Result<PivPublicKey, Error> {
    use rsa::pkcs1::DecodeRsaPublicKey;

    let (key_algorithm, _, certificate_key) =
        crate::certificate_chain::public_key_parts(certificate_der)?;
    match algorithm {
        algorithm if piv_composite_ml_dsa(algorithm).is_some() => {
            let suite = piv_composite_ml_dsa(algorithm).ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
            software_key_core::composite_ml_dsa::validate_public_key(suite, &certificate_key)
                .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            Ok(PivPublicKey::Raw(certificate_key))
        }
        piv::Algorithm::Rsa1024
        | piv::Algorithm::Rsa2048
        | piv::Algorithm::Rsa3072
        | piv::Algorithm::Rsa4096 => {
            let public_key = RsaPublicKey::from_pkcs1_der(&certificate_key)
                .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            if public_key.size() != algorithm.rsa_input_length().unwrap_or_default() {
                return Err(CKR_DEVICE_ERROR.into());
            }
            Ok(PivPublicKey::Rsa(public_key))
        }
        piv::Algorithm::EccP256 | piv::Algorithm::EccP384 => {
            let coordinate_length = piv_ec_coordinate_length(algorithm).unwrap_or_default();
            let point = certificate_key;
            let curve = match algorithm {
                piv::Algorithm::EccP256 => software_key_core::software_signing::EcCurve::P256,
                piv::Algorithm::EccP384 => software_key_core::software_signing::EcCurve::P384,
                _ => return Err(CKR_DATA_INVALID.into()),
            };
            software_key_core::software_signing::SoftwarePublicKey::Ec {
                curve,
                uncompressed: point.clone(),
            }
            .validate()
            .map_err(|_| Error::from(CKR_DATA_INVALID))?;
            if point.len() != coordinate_length * 2 + 1 || point[0] != 0x04 {
                return Err(CKR_DEVICE_ERROR.into());
            }
            Ok(PivPublicKey::Ec(point[1..].to_vec()))
        }
        piv::Algorithm::Ed25519 | piv::Algorithm::X25519 => {
            let expected_oid = match algorithm {
                piv::Algorithm::Ed25519 => "1.3.101.112",
                piv::Algorithm::X25519 => "1.3.101.110",
                _ => return Err(CKR_DATA_INVALID.into()),
            };
            if key_algorithm.to_string() != expected_oid {
                return Err(CKR_DATA_INVALID.into());
            }
            if certificate_key.len() != 32 {
                return Err(CKR_DEVICE_ERROR.into());
            }
            Ok(PivPublicKey::Raw(certificate_key))
        }
        algorithm => {
            if piv_algorithm_from_certificate(certificate_der) != Some(algorithm)
                || piv_pq_public_key_length(algorithm) != Some(certificate_key.len())
            {
                return Err(CKR_DATA_INVALID.into());
            }
            Ok(PivPublicKey::Raw(certificate_key))
        }
    }
}

pub(crate) fn piv_ec_coordinate_length(algorithm: piv::Algorithm) -> Option<usize> {
    match algorithm {
        piv::Algorithm::EccP256 => Some(32),
        piv::Algorithm::EccP384 => Some(48),
        _ => None,
    }
}

pub(crate) fn piv_sign_mechanism_supported(
    algorithm: piv::Algorithm,
    mechanism: CK_MECHANISM_TYPE,
) -> bool {
    match algorithm {
        algorithm if piv_composite_ml_dsa(algorithm).is_some() => {
            piv_composite_ml_dsa(algorithm) == composite_ml_dsa_mechanism(mechanism)
        }
        piv::Algorithm::Rsa1024
        | piv::Algorithm::Rsa2048
        | piv::Algorithm::Rsa3072
        | piv::Algorithm::Rsa4096 => matches!(
            mechanism,
            x if x == CKM_RSA_X_509 as CK_MECHANISM_TYPE
                || x == CKM_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                || x == CKM_SHA1_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_SHA256_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_SHA384_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_SHA512_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_SHA224_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_SHA3_224_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_SHA3_256_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_SHA3_384_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_SHA3_512_RSA_PKCS as CK_MECHANISM_TYPE
                || x == CKM_SHA1_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                || x == CKM_SHA256_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                || x == CKM_SHA384_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                || x == CKM_SHA512_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                || x == CKM_SHA224_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                || x == CKM_SHA3_224_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                || x == CKM_SHA3_256_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                || x == CKM_SHA3_384_RSA_PKCS_PSS as CK_MECHANISM_TYPE
                || x == CKM_SHA3_512_RSA_PKCS_PSS as CK_MECHANISM_TYPE
        ),
        piv::Algorithm::EccP256 | piv::Algorithm::EccP384 => {
            matches!(
                mechanism,
                x if x == CKM_ECDSA as CK_MECHANISM_TYPE
                    || x == CKM_ECDSA_SHA1 as CK_MECHANISM_TYPE
                    || x == CKM_ECDSA_SHA224 as CK_MECHANISM_TYPE
                    || x == CKM_ECDSA_SHA256 as CK_MECHANISM_TYPE
                    || x == CKM_ECDSA_SHA384 as CK_MECHANISM_TYPE
                    || x == CKM_ECDSA_SHA512 as CK_MECHANISM_TYPE
                    || x == CKM_ECDSA_SHA3_224 as CK_MECHANISM_TYPE
                    || x == CKM_ECDSA_SHA3_256 as CK_MECHANISM_TYPE
                    || x == CKM_ECDSA_SHA3_384 as CK_MECHANISM_TYPE
                    || x == CKM_ECDSA_SHA3_512 as CK_MECHANISM_TYPE
            )
        }
        piv::Algorithm::Ed25519 => mechanism == CKM_EDDSA as CK_MECHANISM_TYPE,
        piv::Algorithm::MlDsa44 | piv::Algorithm::MlDsa65 | piv::Algorithm::MlDsa87 => {
            crate::is_ml_dsa_mechanism(mechanism)
        }
        piv::Algorithm::X25519
        | piv::Algorithm::MlKem512
        | piv::Algorithm::MlKem768
        | piv::Algorithm::MlKem1024
        | piv::Algorithm::HybridMlKem768P256
        | piv::Algorithm::HybridMlKem768X25519
        | piv::Algorithm::CompositeMlDsa44P256
        | piv::Algorithm::CompositeMlDsa65P384
        | piv::Algorithm::CompositeMlDsa87P384
        | piv::Algorithm::CompositeMlDsa44Ed25519
        | piv::Algorithm::HybridMlKem1024P384 => false,
    }
}

impl PivSlot {
    fn supports_pq(&self) -> bool {
        self.connector.supports_piv_pqc()
    }
    pub(crate) fn new_with_device(
        connector: Rc<dyn Connector>,
        application_aid: Vec<u8>,
        device: Arc<DeviceContext>,
    ) -> Self {
        let identity = device.identity(connector.connection_epoch());
        let version = identity
            .firmware_version
            .map(|(major, minor, patch)| piv::Version {
                major,
                minor,
                patch,
            })
            .unwrap_or(piv::Version {
                major: 0,
                minor: 0,
                patch: 0,
            });
        let serial = identity.serial;
        Self {
            connector,
            device,
            application_aid,
            slot_description: None,
            version,
            serial,
            keys: Vec::new(),
            certificates: Vec::new(),
            data_objects: Vec::new(),
        }
    }

    fn key_label(key: &PivKey) -> String {
        piv_slot_label(key.slot, false, false)
    }

    fn certificate_label(certificate: &PivCertificate) -> String {
        piv_slot_label(certificate.slot, true, certificate.attestation)
    }

    fn update_device_info(&mut self, info: PivDeviceInfo) {
        self.version = info.version;
        let serial = info.serial.map(|serial| serial.to_string());
        if let Some(serial) = serial {
            self.serial = serial;
        }
    }

    fn reported_version(&self) -> piv::Version {
        if self.version
            != (piv::Version {
                major: 0,
                minor: 0,
                patch: 0,
            })
        {
            return self.version;
        }
        self.connector
            .firmware_version()
            .map(|(major, minor, patch)| piv::Version {
                major,
                minor,
                patch,
            })
            .unwrap_or(self.version)
    }

    fn cache_certificate(
        &mut self,
        slot: piv::Slot,
        algorithm: piv::Algorithm,
        certificate: Vec<u8>,
        data: Vec<u8>,
    ) -> Result<(), Error> {
        self.certificates.retain(|candidate| candidate.slot != slot);
        self.certificates.push(PivCertificate {
            slot,
            algorithm,
            value: certificate.clone(),
            attestation: slot == piv::Slot::Attestation,
        });
        self.data_objects
            .retain(|candidate| candidate.object_id != slot.certificate_object());
        self.data_objects.push(PivDataObject {
            object_id: slot.certificate_object(),
            value: data,
        });
        if slot != piv::Slot::Attestation && !self.keys.iter().any(|key| key.slot == slot) {
            let public_key = piv_public_key_from_certificate(algorithm, &certificate)?;
            self.keys.push(PivKey {
                slot,
                algorithm,
                public_key,
                attestation: Rc::new(RefCell::new(LazyCache::Unattempted)),
                pin_policy: 0,
                touch_policy: 0,
                origin: 0,
            });
        }
        Ok(())
    }
}

impl Slot for PivSlot {
    fn ccid_login_connector(&self) -> Option<Rc<dyn Connector>> {
        Some(self.connector.clone())
    }
    fn shared_storage_namespace(&self) -> Option<&'static str> {
        Some("piv")
    }

    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn device_context(&self) -> Option<Arc<DeviceContext>> {
        Some(self.device.clone())
    }

    fn create_object(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        template: &[CK_ATTRIBUTE],
    ) -> Result<Option<CK_OBJECT_HANDLE>, Error> {
        crate::api::native::create_piv_object_in_slot(self, ctx, session, template)
    }
    fn generate_key_pair(
        &mut self,
        ctx: &mut crate::context::SlotState,
        session: CK_SESSION_HANDLE,
        mechanism: &CK_MECHANISM,
        public: &[CK_ATTRIBUTE],
        private: &[CK_ATTRIBUTE],
    ) -> Result<(CK_OBJECT_HANDLE, CK_OBJECT_HANDLE), Error> {
        crate::api::native::generate_piv_token_pair_in_slot(
            self, ctx, session, mechanism, public, private,
        )
    }
    fn kind(&self) -> SlotKind {
        SlotKind::Ccid(CcidApplication::Piv)
    }
    fn client_auth_search_tier(&self) -> ClientAuthSearchTier {
        ClientAuthSearchTier::HardwareCredential
    }
    fn name(&self) -> String {
        self.slot_description
            .clone()
            .unwrap_or_else(|| format!("{} PIV", self.connector.name()))
    }
    fn manufacturer(&self) -> &str {
        self.connector.manufacturer()
    }
    fn product(&self) -> &str {
        "YubiKey PIV"
    }
    fn model(&self) -> &str {
        self.connector.product()
    }
    fn label(&self) -> String {
        format!("PIV #{}", self.serial())
    }
    fn serial(&self) -> &str {
        &self.serial
    }
    fn major(&self) -> u8 {
        self.version.major
    }
    fn minor(&self) -> u8 {
        self.version.minor
    }
    fn is_present(&self) -> bool {
        self.connector.is_present()
    }
    fn refresh(&self) -> Result<(), Error> {
        self.connector.refresh()
    }
    fn set_discovery_error(&self, error: &Error) {
        self.connector.set_discovery_error(error);
    }
    fn clear_discovery_error(&self) {
        self.connector.clear_discovery_error();
    }
    fn open_session(&mut self, slotID: CK_SLOT_ID, flags: CK_FLAGS) -> Box<dyn BackendSession> {
        Box::new(PivSession {
            slotID,
            flags,
            connector: self.connector.clone(),
        })
    }
    fn supports_login_user(&self) -> bool {
        true
    }
    fn supports_protected_authentication_path(&self, pinentry: &pinentry::Pinentry) -> bool {
        pinentry.is_configured()
    }
    fn login(&mut self, pin: Option<&[u8]>, pinentry: &pinentry::Pinentry) -> Result<(), Error> {
        self.connector
            .establish_secure_channel(&self.application_aid)?;
        let result = (|| {
            let info = if self.connector.secure_channel_required()
                || self.connector.ccid_login_state().is_some()
            {
                PivClient.selected_info(self.connector.as_ref())?
            } else {
                PivClient.select(self.connector.as_ref(), &self.application_aid)?
            };
            self.update_device_info(info);
            let only_never = !self.keys.is_empty()
                && self
                    .keys
                    .iter()
                    .all(|key| !piv_policy_requires_login(key.slot, key.pin_policy));
            let prompted;
            let pin = match pin {
                Some(pin) => pin,
                None if only_never => &[][..],
                None => {
                    let title = self.label();
                    prompted = pinentry.request(pinentry::Prompt {
                        title: &title,
                        description: "Enter the PIV user PIN.",
                        label: "PIV PIN:",
                    })?;
                    prompted.as_slice()
                }
            };
            if !(pin.is_empty() && only_never) {
                PivClient.verify_pin(self.connector.as_ref(), pin)?;
            }
            Ok(())
        })();
        if result.is_err() {
            self.connector.clear_secure_channel();
        }
        result
    }
    fn login_so(&mut self, pin: Option<&[u8]>, pinentry: &pinentry::Pinentry) -> Result<(), Error> {
        let prompted;
        let pin = match pin {
            Some(pin) => pin,
            None => {
                let title = self.label();
                prompted = pinentry.request(pinentry::Prompt {
                    title: &title,
                    description: "Enter the PIV management key as hexadecimal bytes.",
                    label: "Management key:",
                })?;
                prompted.as_slice()
            }
        };
        let key_text = std::str::from_utf8(pin).map_err(|_| Error::from(CKR_PIN_INVALID))?;
        let key = parse_hex(key_text).map_err(|_| Error::from(CKR_PIN_INVALID))?;
        self.connector
            .establish_secure_channel(&self.application_aid)?;
        let result = (|| {
            let info = if self.connector.secure_channel_required()
                || self.connector.ccid_login_state().is_some()
            {
                PivClient.selected_info(self.connector.as_ref())?
            } else {
                PivClient.select(self.connector.as_ref(), &self.application_aid)?
            };
            self.update_device_info(info);
            PivClient.authenticate_management_key(self.connector.as_ref(), &key)?;
            Ok(())
        })();
        if result.is_err() {
            self.connector.clear_secure_channel();
        }
        result
    }
    fn set_pin(&mut self, old_pin: &[u8], new_pin: &[u8]) -> Result<(), Error> {
        self.connector
            .establish_secure_channel(&self.application_aid)?;
        let result = if let Some(old_puk) = old_pin.strip_prefix(b"puk:") {
            if let Some(new_pin) = new_pin.strip_prefix(b"pin:") {
                PivClient.unblock_pin(self.connector.as_ref(), old_puk, new_pin)
            } else {
                let new_puk = new_pin.strip_prefix(b"puk:").unwrap_or(new_pin);
                PivClient.change_puk(self.connector.as_ref(), old_puk, new_puk)
            }
        } else {
            PivClient.change_pin(self.connector.as_ref(), old_pin, new_pin)
        };
        self.connector.clear_secure_channel();
        result
    }
    fn set_so_pin(&mut self, old_pin: &[u8], new_pin: &[u8]) -> Result<(), Error> {
        let old_text = std::str::from_utf8(old_pin).map_err(|_| Error::from(CKR_PIN_INVALID))?;
        let new_text = std::str::from_utf8(new_pin).map_err(|_| Error::from(CKR_PIN_INVALID))?;
        let old_key = parse_hex(old_text).map_err(|_| Error::from(CKR_PIN_INVALID))?;
        let new_key = parse_hex(new_text).map_err(|_| Error::from(CKR_PIN_INVALID))?;
        PivClient.authenticate_management_key(self.connector.as_ref(), &old_key)?;
        let result = PivClient.set_management_key(self.connector.as_ref(), &new_key);
        self.connector.clear_secure_channel();
        result
    }
    fn logout(&mut self) -> Result<(), Error> {
        self.logout_role(LoginRole::User)
    }
    fn logout_role(&mut self, role: LoginRole) -> Result<(), Error> {
        let result = match role {
            LoginRole::User => PivClient.deauthenticate_pin(self.connector.as_ref()),
            LoginRole::So => PivClient.deauthenticate_management_key(self.connector.as_ref()),
        };
        match result {
            Ok(()) => tracing::debug!(
                target: "pkcs11rs::auth",
                component = "piv",
                ?role,
                "PIV role logout completed"
            ),
            Err(error) => tracing::debug!(
                target: "pkcs11rs::auth",
                component = "piv",
                ?role,
                ?error,
                "PIV role de-authentication failed and was ignored"
            ),
        }
        self.connector.clear_secure_channel();
        Ok(())
    }
    fn set_login_role(&self, role: Option<LoginRole>) -> Result<(), Error> {
        // SlotState owns the PKCS #11 role and the applet owns authentication.
        // The connector records which role remains valid for the currently
        // selected PIV applet so applet switches and reconnects invalidate it.
        self.connector.set_ccid_login_state(match role {
            Some(LoginRole::User) => CcidLoginState::User,
            Some(LoginRole::So) => CcidLoginState::So,
            None => CcidLoginState::Public,
        })
    }
    fn login_context_specific(
        &mut self,
        pin: &[u8],
        _extended: bool,
        _rp_id: Option<&str>,
    ) -> Result<Option<crate::ctap::CredentialAuthorization>, Error> {
        PivClient.verify_pin(self.connector.as_ref(), pin)?;
        Ok(None)
    }
    fn init_slot(&mut self) -> Result<(), Error> {
        self.connector.clear_secure_channel();
        let info = PivClient.select(self.connector.as_ref(), &self.application_aid)?;
        self.update_device_info(info);
        self.keys.clear();
        self.certificates.clear();
        self.data_objects.clear();
        for slot in piv::Slot::all().iter().copied() {
            let metadata = if slot == piv::Slot::Attestation {
                None
            } else {
                PivClient.metadata(self.connector.as_ref(), slot).ok()
            };
            let metadata_key = metadata.as_ref().and_then(|metadata| {
                let algorithm = metadata
                    .algorithm
                    .and_then(piv::Algorithm::from_id)
                    .filter(|algorithm| {
                        piv_algorithm_supported(self.version, *algorithm, self.supports_pq())
                    })?;
                let public_key = metadata
                    .public_key
                    .as_deref()
                    .and_then(|encoded| piv::parse_metadata_public_key(algorithm, encoded).ok())
                    .and_then(|key| piv_public_key_from_metadata(algorithm, key).ok())?;
                Some((algorithm, public_key, metadata.clone()))
            });
            let certificate_data = PivClient
                .get_data(self.connector.as_ref(), slot.certificate_object())
                .ok();
            if let Some(value) = certificate_data.as_ref() {
                self.data_objects.push(PivDataObject {
                    object_id: slot.certificate_object(),
                    value: value.clone(),
                });
            }
            let certificate = certificate_data
                .as_deref()
                .and_then(|value| piv::decode_certificate_object(value).ok());
            let certificate_algorithm = certificate
                .as_deref()
                .and_then(piv_algorithm_from_certificate);
            if let (Some(algorithm), Some(value)) = (certificate_algorithm, certificate.clone())
                && piv_algorithm_supported(self.version, algorithm, self.supports_pq())
            {
                self.certificates.push(PivCertificate {
                    slot,
                    algorithm,
                    value,
                    attestation: slot == piv::Slot::Attestation,
                });
            }
            if slot == piv::Slot::Attestation {
                continue;
            }
            let (algorithm, public_key, metadata) = if let Some(key) = metadata_key {
                (key.0, key.1, key.2)
            } else if let (Some(certificate), Some(algorithm)) =
                (certificate.as_deref(), certificate_algorithm)
            {
                if !piv_algorithm_supported(self.version, algorithm, self.supports_pq()) {
                    continue;
                }
                let Ok(public_key) = piv_public_key_from_certificate(algorithm, certificate) else {
                    continue;
                };
                let metadata = metadata.unwrap_or(piv::Metadata {
                    algorithm: None,
                    pin_policy: None,
                    touch_policy: None,
                    origin: None,
                    public_key: None,
                });
                (algorithm, public_key, metadata)
            } else {
                continue;
            };
            self.keys.push(PivKey {
                slot,
                algorithm,
                public_key,
                attestation: Rc::new(RefCell::new(LazyCache::Unattempted)),
                pin_policy: metadata.pin_policy.unwrap_or(0),
                touch_policy: metadata.touch_policy.unwrap_or(0),
                origin: metadata.origin.unwrap_or(0),
            });
        }
        for mapping in piv::DATA_OBJECTS
            .iter()
            .filter(|mapping| mapping.slot.is_none())
        {
            if let Ok(value) = PivClient.get_data(self.connector.as_ref(), mapping.object_id) {
                self.data_objects.push(PivDataObject {
                    object_id: mapping.object_id,
                    value,
                });
            }
        }
        Ok(())
    }
    fn get_slot_info(&self, info: &mut CK_SLOT_INFO) -> Result<(), Error> {
        self.format_slot_info(info);
        let identity = self.device.identity(self.connector.connection_epoch());
        str_pad(&identity.manufacturer, &mut info.manufacturerID);
        let version = self.reported_version();
        info.firmwareVersion.major = version.major;
        info.firmwareVersion.minor = version.minor.saturating_mul(10) + version.patch;
        Ok(())
    }
    fn get_token_info(&self, info: &mut CK_TOKEN_INFO) -> Result<(), Error> {
        self.format_token_info(info);
        let identity = self.device.identity(self.connector.connection_epoch());
        str_pad(&identity.manufacturer, &mut info.manufacturerID);
        str_pad(&identity.product, &mut info.model);
        info.ulMaxPinLen = 64;
        info.ulMinPinLen = 6;
        let version = self.reported_version();
        info.firmwareVersion.major = version.major;
        info.firmwareVersion.minor = version.minor.saturating_mul(10) + version.patch;
        Ok(())
    }
    fn key_mechanism_operations(
        &self,
        key: &TokenObject,
        mechanism: CK_MECHANISM_TYPE,
    ) -> CK_FLAGS {
        let mut flags = crate::key_mechanisms::operations(key, mechanism);
        if let KeyMaterial::PivPrivate { algorithm, .. } = &key.material
            && !piv_sign_mechanism_supported(*algorithm, mechanism)
        {
            flags &= !(CKF_SIGN as CK_FLAGS);
        }
        flags
    }
    fn backend_mechanisms(&self) -> Vec<MechanismDetails> {
        let mut mechanisms = Vec::new();
        let firmware_5_7 = (self.reported_version().major, self.reported_version().minor) >= (5, 7);
        let rsa_max = if firmware_5_7 { 4096 } else { 2048 };
        let ec_sizes = [256, 384];
        let mut add = |type_, min_key_size, max_key_size, flags| {
            mechanisms.push(MechanismDetails {
                type_,
                min_key_size,
                max_key_size,
                flags,
            });
        };
        for type_ in [
            CKM_RSA_X_509,
            CKM_RSA_PKCS,
            CKM_RSA_PKCS_OAEP,
            CKM_RSA_PKCS_PSS,
            CKM_SHA1_RSA_PKCS,
            CKM_SHA224_RSA_PKCS,
            CKM_SHA256_RSA_PKCS,
            CKM_SHA384_RSA_PKCS,
            CKM_SHA512_RSA_PKCS,
            CKM_SHA3_224_RSA_PKCS,
            CKM_SHA3_256_RSA_PKCS,
            CKM_SHA3_384_RSA_PKCS,
            CKM_SHA3_512_RSA_PKCS,
            CKM_SHA1_RSA_PKCS_PSS,
            CKM_SHA224_RSA_PKCS_PSS,
            CKM_SHA256_RSA_PKCS_PSS,
            CKM_SHA384_RSA_PKCS_PSS,
            CKM_SHA512_RSA_PKCS_PSS,
            CKM_SHA3_224_RSA_PKCS_PSS,
            CKM_SHA3_256_RSA_PKCS_PSS,
            CKM_SHA3_384_RSA_PKCS_PSS,
            CKM_SHA3_512_RSA_PKCS_PSS,
        ] {
            let flags = if type_ == CKM_RSA_PKCS {
                (CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY) as CK_FLAGS
            } else if type_ == CKM_RSA_PKCS_OAEP {
                (CKF_ENCRYPT | CKF_DECRYPT) as CK_FLAGS
            } else if type_ == CKM_RSA_X_509 {
                (CKF_ENCRYPT | CKF_DECRYPT | CKF_SIGN | CKF_VERIFY) as CK_FLAGS
            } else {
                (CKF_SIGN | CKF_VERIFY) as CK_FLAGS
            };
            add(type_ as CK_MECHANISM_TYPE, 1024, rsa_max, flags);
        }
        for type_ in [
            CKM_ECDSA,
            CKM_ECDSA_SHA1,
            CKM_ECDSA_SHA224,
            CKM_ECDSA_SHA256,
            CKM_ECDSA_SHA384,
            CKM_ECDSA_SHA512,
            CKM_ECDSA_SHA3_224,
            CKM_ECDSA_SHA3_256,
            CKM_ECDSA_SHA3_384,
            CKM_ECDSA_SHA3_512,
        ] {
            add(
                type_ as CK_MECHANISM_TYPE,
                ec_sizes[0],
                ec_sizes[1],
                (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            );
        }
        add(
            CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            1024,
            rsa_max,
            CKF_GENERATE_KEY_PAIR as CK_FLAGS,
        );
        add(
            CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
            ec_sizes[0],
            ec_sizes[1],
            CKF_GENERATE_KEY_PAIR as CK_FLAGS,
        );
        if firmware_5_7 {
            add(
                CKM_EDDSA as CK_MECHANISM_TYPE,
                255,
                255,
                (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            );
            add(
                CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
                255,
                255,
                CKF_GENERATE_KEY_PAIR as CK_FLAGS,
            );
            add(
                CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
                255,
                255,
                CKF_GENERATE_KEY_PAIR as CK_FLAGS,
            );
        }
        if self.supports_pq() {
            for suite in CompositeMlDsaConstruction::ALL {
                let size = suite.public_key_length() as CK_ULONG;
                add(
                    composite_ml_dsa_keypair(suite),
                    size,
                    size,
                    CKF_GENERATE_KEY_PAIR as _,
                );
                add(
                    composite_ml_dsa_operation(suite),
                    size,
                    size,
                    (CKF_SIGN | CKF_VERIFY) as _,
                );
            }
            add(
                CKM_ML_DSA as CK_MECHANISM_TYPE,
                1312,
                2592,
                (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            );
            add(
                CKM_HASH_ML_DSA as CK_MECHANISM_TYPE,
                1312,
                2592,
                (CKF_SIGN | CKF_VERIFY) as CK_FLAGS,
            );
            for mechanism in crate::HASH_ML_DSA_MECHANISMS {
                add(mechanism, 1312, 2592, (CKF_SIGN | CKF_VERIFY) as CK_FLAGS);
            }
            add(
                CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
                1312,
                2592,
                CKF_GENERATE_KEY_PAIR as CK_FLAGS,
            );
            add(
                CKM_ML_KEM as CK_MECHANISM_TYPE,
                800,
                1568,
                (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
            );
            add(
                CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
                800,
                1568,
                CKF_GENERATE_KEY_PAIR as CK_FLAGS,
            );
            for (operation, generation, size) in [
                (
                    CKM_PKCS11RS_MLKEM768_P256,
                    CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN,
                    1249,
                ),
                (
                    CKM_PKCS11RS_MLKEM768_X25519,
                    CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN,
                    1216,
                ),
                (
                    CKM_PKCS11RS_MLKEM1024_P384,
                    CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN,
                    1665,
                ),
            ] {
                add(
                    operation,
                    size,
                    size,
                    (CKF_ENCAPSULATE | CKF_DECAPSULATE) as CK_FLAGS,
                );
                add(generation, size, size, CKF_GENERATE_KEY_PAIR as CK_FLAGS);
            }
        }
        mechanisms.push(MechanismDetails {
            type_: CKM_ECDH1_DERIVE as CK_MECHANISM_TYPE,
            min_key_size: if firmware_5_7 { 255 } else { 256 },
            max_key_size: 384,
            flags: CKF_DERIVE as CK_FLAGS,
        });
        mechanisms.push(MechanismDetails {
            type_: CKM_ECDH1_COFACTOR_DERIVE as CK_MECHANISM_TYPE,
            min_key_size: if firmware_5_7 { 255 } else { 256 },
            max_key_size: 384,
            flags: CKF_DERIVE as CK_FLAGS,
        });
        for mechanism in &mut mechanisms {
            mechanism.flags |= CKF_HW as CK_FLAGS;
        }
        mechanisms
    }
    fn supports_public_certificates_token_profile(&self, _slot_id: CK_SLOT_ID) -> bool {
        true
    }
    fn clear_session(&mut self) {
        self.connector.clear_secure_channel();
    }
    fn clear_lost_login(&mut self) {
        self.connector.reconcile_lost_applet_login();
    }
    fn login_is_active(&self) -> bool {
        matches!(
            self.connector.ccid_login_state(),
            Some(CcidLoginState::User | CcidLoginState::So)
        )
    }
    fn backend_session_is_active(&self) -> bool {
        false
    }
    fn piv_generate_key_pair(
        &mut self,
        slot: piv::Slot,
        algorithm: piv::Algorithm,
        pin_policy: u8,
        touch_policy: u8,
    ) -> Result<(), Error> {
        if !piv_algorithm_supported(self.reported_version(), algorithm, self.supports_pq()) {
            return Err(CKR_MECHANISM_INVALID.into());
        }
        let public_key = observe_piv_authentication_result(
            self.connector.as_ref(),
            LoginRole::So,
            PivClient.generate_key_pair(
                self.connector.as_ref(),
                slot,
                algorithm,
                pin_policy,
                touch_policy,
            ),
        )?;
        let public_key = piv_public_key_from_metadata(algorithm, public_key)?;
        self.keys.retain(|key| key.slot != slot);
        self.keys.push(PivKey {
            slot,
            algorithm,
            public_key,
            attestation: Rc::new(RefCell::new(LazyCache::Unattempted)),
            pin_policy,
            touch_policy,
            origin: piv::ORIGIN_GENERATED,
        });
        Ok(())
    }
    fn piv_import_private_key(
        &mut self,
        slot: piv::Slot,
        key: &piv::PrivateKeyImport,
        pin_policy: u8,
        touch_policy: u8,
    ) -> Result<(), Error> {
        if !piv_algorithm_supported(self.reported_version(), key.algorithm, self.supports_pq()) {
            return Err(CKR_MECHANISM_INVALID.into());
        }
        observe_piv_authentication_result(
            self.connector.as_ref(),
            LoginRole::So,
            PivClient.import_private_key(
                self.connector.as_ref(),
                slot,
                key,
                pin_policy,
                touch_policy,
            ),
        )?;
        let public_key = piv_public_key_from_metadata(key.algorithm, key.public_key.clone())?;
        self.keys.retain(|candidate| candidate.slot != slot);
        self.keys.push(PivKey {
            slot,
            algorithm: key.algorithm,
            public_key,
            attestation: Rc::new(RefCell::new(LazyCache::Unattempted)),
            pin_policy,
            touch_policy,
            origin: piv::ORIGIN_IMPORTED,
        });
        Ok(())
    }
    fn piv_import_certificate(&mut self, slot: piv::Slot, certificate: &[u8]) -> Result<(), Error> {
        let algorithm = piv_algorithm_from_certificate(certificate).ok_or(CKR_DATA_INVALID)?;
        if !piv_algorithm_supported(self.reported_version(), algorithm, self.supports_pq()) {
            return Err(CKR_KEY_TYPE_INCONSISTENT.into());
        }
        let data = observe_piv_authentication_result(
            self.connector.as_ref(),
            LoginRole::So,
            PivClient.put_certificate(self.connector.as_ref(), slot, certificate),
        )?;
        self.cache_certificate(slot, algorithm, certificate.to_vec(), data)
    }
    fn piv_delete_key(&mut self, slot: piv::Slot) -> Result<(), Error> {
        if (self.reported_version().major, self.reported_version().minor) < (5, 7) {
            return Err(CKR_FUNCTION_NOT_SUPPORTED.into());
        }
        observe_piv_authentication_result(
            self.connector.as_ref(),
            LoginRole::So,
            PivClient.delete_key(self.connector.as_ref(), slot),
        )?;
        self.keys.retain(|key| key.slot != slot);
        Ok(())
    }
    fn piv_delete_certificate(&mut self, slot: piv::Slot) -> Result<(), Error> {
        observe_piv_authentication_result(
            self.connector.as_ref(),
            LoginRole::So,
            PivClient.delete_certificate(self.connector.as_ref(), slot),
        )?;
        self.certificates
            .retain(|certificate| certificate.slot != slot);
        self.data_objects
            .retain(|object| object.object_id != slot.certificate_object());
        Ok(())
    }
    fn piv_write_data(&mut self, object_id: u32, value: &[u8]) -> Result<(), Error> {
        if !piv::data_object_allowed(object_id) {
            return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
        }
        if let Some(slot) = piv::data_object_mapping(object_id).and_then(|mapping| mapping.slot) {
            let certificate = piv::decode_certificate_object(value)?;
            let algorithm = piv_algorithm_from_certificate(&certificate).ok_or(CKR_DATA_INVALID)?;
            if !piv_algorithm_supported(self.reported_version(), algorithm, self.supports_pq()) {
                return Err(CKR_KEY_TYPE_INCONSISTENT.into());
            }
            observe_piv_authentication_result(
                self.connector.as_ref(),
                LoginRole::So,
                PivClient.put_data(self.connector.as_ref(), object_id, value),
            )?;
            return self.cache_certificate(slot, algorithm, certificate, value.to_vec());
        }
        observe_piv_authentication_result(
            self.connector.as_ref(),
            LoginRole::So,
            PivClient.put_data(self.connector.as_ref(), object_id, value),
        )?;
        self.data_objects
            .retain(|object| object.object_id != object_id);
        self.data_objects.push(PivDataObject {
            object_id,
            value: value.to_vec(),
        });
        Ok(())
    }
    fn piv_delete_data(&mut self, object_id: u32) -> Result<(), Error> {
        if !piv::data_object_allowed(object_id) {
            return Err(CKR_ATTRIBUTE_VALUE_INVALID.into());
        }
        if let Some(slot) = piv::data_object_mapping(object_id).and_then(|mapping| mapping.slot) {
            observe_piv_authentication_result(
                self.connector.as_ref(),
                LoginRole::So,
                PivClient.delete_certificate(self.connector.as_ref(), slot),
            )?;
            self.certificates
                .retain(|certificate| certificate.slot != slot);
            self.data_objects
                .retain(|object| object.object_id != object_id);
            return Ok(());
        }
        observe_piv_authentication_result(
            self.connector.as_ref(),
            LoginRole::So,
            PivClient.put_data(self.connector.as_ref(), object_id, &[]),
        )?;
        self.data_objects
            .retain(|object| object.object_id != object_id);
        Ok(())
    }
    fn backend_token_objects(&self, slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        let mut objects = Vec::with_capacity(self.keys.len() * 2 + self.certificates.len() + 4);
        for key in &self.keys {
            if key.slot == piv::Slot::Attestation {
                continue;
            }
            let id = vec![key.slot.cka_id()];
            let fingerprint = piv_key_fingerprint(key)?;
            let public_label = Self::key_label(key);
            let private_label = public_label.clone();
            let key_type = key.public_key.key_type(key.algorithm);
            let is_rsa = key.algorithm.rsa_input_length().is_some();
            let can_sign = !matches!(
                key.algorithm,
                piv::Algorithm::X25519
                    | piv::Algorithm::MlKem512
                    | piv::Algorithm::MlKem768
                    | piv::Algorithm::MlKem1024
                    | piv::Algorithm::HybridMlKem768P256
                    | piv::Algorithm::HybridMlKem768X25519
                    | piv::Algorithm::HybridMlKem1024P384
            );
            let can_kem = matches!(
                key.algorithm,
                piv::Algorithm::MlKem512
                    | piv::Algorithm::MlKem768
                    | piv::Algorithm::MlKem1024
                    | piv::Algorithm::HybridMlKem768P256
                    | piv::Algorithm::HybridMlKem768X25519
                    | piv::Algorithm::HybridMlKem1024P384
            );
            let private = true;
            let local = key.origin == piv::ORIGIN_GENERATED;
            let key_gen_mechanism = local.then_some(match key.algorithm {
                piv::Algorithm::Rsa1024
                | piv::Algorithm::Rsa2048
                | piv::Algorithm::Rsa3072
                | piv::Algorithm::Rsa4096 => CKM_RSA_PKCS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
                piv::Algorithm::EccP256 | piv::Algorithm::EccP384 => {
                    CKM_EC_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                }
                piv::Algorithm::Ed25519 => CKM_EC_EDWARDS_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
                piv::Algorithm::X25519 => CKM_EC_MONTGOMERY_KEY_PAIR_GEN as CK_MECHANISM_TYPE,
                piv::Algorithm::MlDsa44 | piv::Algorithm::MlDsa65 | piv::Algorithm::MlDsa87 => {
                    CKM_ML_DSA_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                }
                piv::Algorithm::MlKem512 | piv::Algorithm::MlKem768 | piv::Algorithm::MlKem1024 => {
                    CKM_ML_KEM_KEY_PAIR_GEN as CK_MECHANISM_TYPE
                }
                piv::Algorithm::CompositeMlDsa44P256 => {
                    crate::CKM_PKCS11RS_MLDSA44_P256_KEY_PAIR_GEN
                }
                piv::Algorithm::CompositeMlDsa65P384 => {
                    crate::CKM_PKCS11RS_MLDSA65_P384_KEY_PAIR_GEN
                }
                piv::Algorithm::CompositeMlDsa87P384 => {
                    crate::CKM_PKCS11RS_MLDSA87_P384_KEY_PAIR_GEN
                }
                piv::Algorithm::CompositeMlDsa44Ed25519 => {
                    crate::CKM_PKCS11RS_MLDSA44_ED25519_KEY_PAIR_GEN
                }
                piv::Algorithm::HybridMlKem768P256 => CKM_PKCS11RS_MLKEM768_P256_KEY_PAIR_GEN,
                piv::Algorithm::HybridMlKem768X25519 => CKM_PKCS11RS_MLKEM768_X25519_KEY_PAIR_GEN,
                piv::Algorithm::HybridMlKem1024P384 => CKM_PKCS11RS_MLKEM1024_P384_KEY_PAIR_GEN,
            });
            let can_decrypt = is_rsa
                && matches!(
                    key.slot,
                    piv::Slot::KeyManagement
                        | piv::Slot::Retired1
                        | piv::Slot::Retired2
                        | piv::Slot::Retired3
                        | piv::Slot::Retired4
                        | piv::Slot::Retired5
                        | piv::Slot::Retired6
                        | piv::Slot::Retired7
                        | piv::Slot::Retired8
                        | piv::Slot::Retired9
                        | piv::Slot::Retired10
                        | piv::Slot::Retired11
                        | piv::Slot::Retired12
                        | piv::Slot::Retired13
                        | piv::Slot::Retired14
                        | piv::Slot::Retired15
                        | piv::Slot::Retired16
                        | piv::Slot::Retired17
                        | piv::Slot::Retired18
                        | piv::Slot::Retired19
                        | piv::Slot::Retired20
                );
            let public_key = match &key.public_key {
                PivPublicKey::Rsa(public_key) => PublicKeyMaterial::Rsa(public_key.clone()),
                PivPublicKey::Raw(public_key)
                    if matches!(
                        key.algorithm,
                        piv::Algorithm::MlKem512
                            | piv::Algorithm::MlKem768
                            | piv::Algorithm::MlKem1024
                    ) =>
                {
                    PublicKeyMaterial::MlKem {
                        parameter_set: piv_pq_parameter_set(key.algorithm)
                            .ok_or(CKR_KEY_TYPE_INCONSISTENT)?,
                        public_key: public_key.clone(),
                    }
                }
                PivPublicKey::Raw(public_key) if piv_composite_ml_dsa(key.algorithm).is_some() => {
                    PublicKeyMaterial::CompositeMlDsa {
                        construction: piv_composite_ml_dsa(key.algorithm)
                            .ok_or(CKR_DATA_INVALID)?,
                        public_key: public_key.clone(),
                    }
                }
                PivPublicKey::Raw(public_key) if can_kem => PublicKeyMaterial::HybridKem {
                    construction: match key.algorithm {
                        piv::Algorithm::HybridMlKem768P256 => HybridKemConstruction::MlKem768P256,
                        piv::Algorithm::HybridMlKem768X25519 => {
                            HybridKemConstruction::MlKem768X25519
                        }
                        piv::Algorithm::HybridMlKem1024P384 => HybridKemConstruction::MlKem1024P384,
                        _ => return Err(CKR_KEY_TYPE_INCONSISTENT.into()),
                    },
                    public_key: public_key.clone(),
                },
                PivPublicKey::Raw(public_key)
                    if matches!(
                        key.algorithm,
                        piv::Algorithm::MlDsa44 | piv::Algorithm::MlDsa65 | piv::Algorithm::MlDsa87
                    ) =>
                {
                    PublicKeyMaterial::MlDsa {
                        parameter_set: piv_pq_parameter_set(key.algorithm)
                            .ok_or(CKR_KEY_TYPE_INCONSISTENT)?,
                        public_key: public_key.clone(),
                    }
                }
                PivPublicKey::Ec(public_key) | PivPublicKey::Raw(public_key) => {
                    PublicKeyMaterial::Ec {
                        parameters: piv_ec_parameters(key.algorithm)
                            .ok_or(CKR_KEY_TYPE_INCONSISTENT)?
                            .to_vec(),
                        public_key: public_key.clone(),
                    }
                }
            };
            let private_material = KeyMaterial::PivPrivate {
                slot: key.slot,
                algorithm: key.algorithm,
                pin_policy: key.pin_policy,
                touch_policy: key.touch_policy,
            };
            let public_material = KeyMaterial::Public(public_key.clone());
            objects.push(TokenObject {
                slot_id: Some(slot_id),
                unique_id: format!("piv-{:02x}-{fingerprint}-public", key.slot as u8),
                class: CKO_PUBLIC_KEY as CK_OBJECT_CLASS,
                key_type,
                label: public_label,
                id: id.clone(),
                token: true,
                private: false,
                encrypt: is_rsa,
                decrypt: false,
                sign: false,
                verify: can_sign,
                derive: false,
                wrap: false,
                unwrap: false,
                encapsulate: can_kem,
                decapsulate: false,
                sensitive: false,
                extractable: true,
                always_sensitive: false,
                never_extractable: false,
                local,
                key_gen_mechanism,
                allowed_mechanisms: None,
                wrap_with_trusted: false,
                policy_templates: crate::KeyPolicyTemplates::default(),
                creator_session: None,
                public_key: None,
                rp_id: None,
                material: public_material,
            });
            objects.push(TokenObject {
                slot_id: Some(slot_id),
                unique_id: format!("piv-{:02x}-{fingerprint}-private", key.slot as u8),
                class: CKO_PRIVATE_KEY as CK_OBJECT_CLASS,
                key_type,
                label: private_label,
                id,
                token: true,
                private,
                encrypt: false,
                decrypt: can_decrypt,
                sign: can_sign,
                verify: false,
                derive: matches!(
                    key.algorithm,
                    piv::Algorithm::EccP256 | piv::Algorithm::EccP384 | piv::Algorithm::X25519
                ),
                wrap: false,
                unwrap: false,
                encapsulate: false,
                decapsulate: can_kem,
                sensitive: true,
                extractable: false,
                always_sensitive: local,
                never_extractable: local,
                local,
                key_gen_mechanism,
                allowed_mechanisms: None,
                wrap_with_trusted: false,
                policy_templates: crate::KeyPolicyTemplates::default(),
                creator_session: None,
                public_key: Some(public_key),
                rp_id: None,
                material: private_material,
            });
        }
        for certificate in &self.certificates {
            let fingerprint = native_object_fingerprint(&certificate.value)?;
            let key_type = match certificate.algorithm {
                piv::Algorithm::Rsa1024
                | piv::Algorithm::Rsa2048
                | piv::Algorithm::Rsa3072
                | piv::Algorithm::Rsa4096 => CKK_RSA as CK_KEY_TYPE,
                piv::Algorithm::EccP256 | piv::Algorithm::EccP384 => CKK_EC as CK_KEY_TYPE,
                piv::Algorithm::Ed25519 => CKK_EC_EDWARDS as CK_KEY_TYPE,
                piv::Algorithm::X25519 => CKK_EC_MONTGOMERY as CK_KEY_TYPE,
                piv::Algorithm::MlDsa44 | piv::Algorithm::MlDsa65 | piv::Algorithm::MlDsa87 => {
                    CKK_ML_DSA as CK_KEY_TYPE
                }
                piv::Algorithm::MlKem512 | piv::Algorithm::MlKem768 | piv::Algorithm::MlKem1024 => {
                    CKK_ML_KEM as CK_KEY_TYPE
                }
                piv::Algorithm::CompositeMlDsa44P256 => crate::CKK_PKCS11RS_MLDSA44_P256,
                piv::Algorithm::CompositeMlDsa65P384 => crate::CKK_PKCS11RS_MLDSA65_P384,
                piv::Algorithm::CompositeMlDsa87P384 => crate::CKK_PKCS11RS_MLDSA87_P384,
                piv::Algorithm::CompositeMlDsa44Ed25519 => crate::CKK_PKCS11RS_MLDSA44_ED25519,
                piv::Algorithm::HybridMlKem768P256 => CKK_PKCS11RS_MLKEM768_P256,
                piv::Algorithm::HybridMlKem768X25519 => CKK_PKCS11RS_MLKEM768_X25519,
                piv::Algorithm::HybridMlKem1024P384 => CKK_PKCS11RS_MLKEM1024_P384,
            };
            objects.push(TokenObject {
                slot_id: Some(slot_id),
                unique_id: format!(
                    "piv-{:02x}-{fingerprint}-{}certificate",
                    certificate.slot as u8,
                    if certificate.attestation {
                        "attestation-"
                    } else {
                        ""
                    }
                ),
                class: CKO_CERTIFICATE as CK_OBJECT_CLASS,
                key_type,
                label: Self::certificate_label(certificate),
                id: vec![certificate.slot.cka_id()],
                token: true,
                private: false,
                encrypt: false,
                decrypt: false,
                sign: false,
                verify: false,
                derive: false,
                wrap: false,
                unwrap: false,
                encapsulate: false,
                decapsulate: false,
                sensitive: false,
                extractable: true,
                always_sensitive: false,
                never_extractable: false,
                local: false,
                key_gen_mechanism: None,
                allowed_mechanisms: None,
                wrap_with_trusted: false,
                policy_templates: crate::KeyPolicyTemplates::default(),
                creator_session: None,
                public_key: None,
                rp_id: None,
                material: KeyMaterial::PivCertificate {
                    algorithm: certificate.algorithm,
                    value: certificate.value.clone(),
                    attestation: certificate.attestation,
                },
            });
        }
        for key in &self.keys {
            if key.slot == piv::Slot::Attestation {
                continue;
            }
            let key_type = key.public_key.key_type(key.algorithm);
            let fingerprint = piv_key_fingerprint(key)?;
            objects.push(TokenObject {
                slot_id: Some(slot_id),
                unique_id: format!("piv-{:02x}-{fingerprint}-attestation", key.slot as u8),
                class: CKO_CERTIFICATE as CK_OBJECT_CLASS,
                key_type,
                label: piv_slot_label(key.slot, true, true),
                id: vec![key.slot.cka_id()],
                token: false,
                private: false,
                encrypt: false,
                decrypt: false,
                sign: false,
                verify: false,
                derive: false,
                wrap: false,
                unwrap: false,
                encapsulate: false,
                decapsulate: false,
                sensitive: false,
                extractable: true,
                always_sensitive: false,
                never_extractable: false,
                local: true,
                key_gen_mechanism: None,
                allowed_mechanisms: None,
                wrap_with_trusted: false,
                policy_templates: crate::KeyPolicyTemplates::default(),
                creator_session: None,
                public_key: None,
                rp_id: None,
                material: KeyMaterial::PivAttestation {
                    connector: self.connector.clone(),
                    slot: key.slot,
                    algorithm: key.algorithm,
                    cache: key.attestation.clone(),
                },
            });
        }
        for data in &self.data_objects {
            let fingerprint = native_object_fingerprint(&data.value)?;
            objects.push(TokenObject {
                slot_id: Some(slot_id),
                unique_id: format!("piv-data-{:06x}-{fingerprint}", data.object_id),
                class: CKO_DATA as CK_OBJECT_CLASS,
                key_type: 0,
                label: piv::data_object_name(data.object_id),
                id: piv::data_object_mapping(data.object_id)
                    .map(|mapping| vec![mapping.cka_id])
                    .unwrap_or_default(),
                token: true,
                private: false,
                encrypt: false,
                decrypt: false,
                sign: false,
                verify: false,
                derive: false,
                wrap: false,
                unwrap: false,
                encapsulate: false,
                decapsulate: false,
                sensitive: false,
                extractable: true,
                always_sensitive: false,
                never_extractable: false,
                local: false,
                key_gen_mechanism: None,
                allowed_mechanisms: None,
                wrap_with_trusted: false,
                policy_templates: crate::KeyPolicyTemplates::default(),
                creator_session: None,
                public_key: None,
                rp_id: None,
                material: KeyMaterial::PivData {
                    object_id: data.object_id,
                    value: data.value.clone(),
                },
            });
        }
        Ok(objects)
    }

    fn session_objects(&self, slot_id: CK_SLOT_ID) -> Result<Vec<TokenObject>, Error> {
        Ok(self
            .token_objects(slot_id)?
            .into_iter()
            .filter(|object| !object.token)
            .collect())
    }
}

#[derive(Debug)]

pub(crate) struct PivSession {
    slotID: CK_SLOT_ID,
    flags: CK_FLAGS,
    connector: Rc<dyn Connector>,
}

impl BackendSession for PivSession {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn slotID(&self) -> CK_SLOT_ID {
        self.slotID
    }
    fn flags(&self) -> CK_FLAGS {
        self.flags
    }
    fn get_session_info(&self) -> Result<(), Error> {
        Ok(())
    }
    fn piv_sign(
        &self,
        slot: piv::Slot,
        algorithm: piv::Algorithm,
        input: &[u8],
        pin_policy: u8,
        ml_dsa: Option<&MlDsaSignatureParameters>,
    ) -> Result<Vec<u8>, Error> {
        let result = PivClient.sign(self.connector.as_ref(), slot, algorithm, input, ml_dsa);
        if piv_effective_pin_policy(slot, pin_policy) == 2 {
            observe_piv_authentication_result(self.connector.as_ref(), LoginRole::User, result)
        } else {
            result
        }
    }
    fn piv_decipher(
        &self,
        slot: piv::Slot,
        algorithm: piv::Algorithm,
        input: &[u8],
        pin_policy: u8,
    ) -> Result<Vec<u8>, Error> {
        let result = PivClient.decipher(self.connector.as_ref(), slot, algorithm, input);
        if piv_effective_pin_policy(slot, pin_policy) == 2 {
            observe_piv_authentication_result(self.connector.as_ref(), LoginRole::User, result)
        } else {
            result
        }
    }
    fn piv_decapsulate(
        &self,
        slot: piv::Slot,
        algorithm: piv::Algorithm,
        ciphertext: &[u8],
        pin_policy: u8,
    ) -> Result<Vec<u8>, Error> {
        let result = PivClient.decapsulate(self.connector.as_ref(), slot, algorithm, ciphertext);
        if piv_effective_pin_policy(slot, pin_policy) == 2 {
            observe_piv_authentication_result(self.connector.as_ref(), LoginRole::User, result)
        } else {
            result
        }
    }
}
