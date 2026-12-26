use super::*;
use crate::ApduCapabilities;
use std::{cell::RefCell, collections::VecDeque, time::Duration};

#[derive(Debug)]
struct ScriptedConnector {
    virtual_pqc: bool,
    responses: RefCell<VecDeque<Vec<u8>>>,
    commands: RefCell<Vec<Vec<u8>>>,
}

impl ScriptedConnector {
    fn new(responses: Vec<Vec<u8>>) -> Self {
        Self {
            virtual_pqc: false,
            responses: RefCell::new(responses.into()),
            commands: RefCell::new(Vec::new()),
        }
    }
}

impl Connector for ScriptedConnector {
    fn supports_virtual_piv_pqc(&self) -> bool {
        self.virtual_pqc
    }
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn manufacturer(&self) -> &str {
        "Yubico"
    }
    fn product(&self) -> &str {
        "YubiKey"
    }
    fn major(&self) -> u8 {
        5
    }
    fn minor(&self) -> u8 {
        7
    }
    fn is_present(&self) -> bool {
        true
    }
    fn buffer_size(&self) -> usize {
        4096
    }
    fn apdu_capabilities(&self) -> ApduCapabilities {
        ApduCapabilities::SHORT_ONLY
    }
    fn transmit<'a>(
        &self,
        command: &[u8],
        receive: &'a mut [u8],
        _timeout: Duration,
    ) -> Result<&'a [u8], Error> {
        self.commands.borrow_mut().push(command.to_vec());
        let response = self
            .responses
            .borrow_mut()
            .pop_front()
            .ok_or(CKR_DEVICE_ERROR)?;
        receive[..response.len()].copy_from_slice(&response);
        Ok(&receive[..response.len()])
    }
}

fn response(data: &[u8], status: u16) -> Vec<u8> {
    let mut response = data.to_vec();
    response.extend_from_slice(&status.to_be_bytes());
    response
}

#[derive(Debug)]
struct ManagementConnector {
    commands: RefCell<Vec<Vec<u8>>>,
}

impl Connector for ManagementConnector {
    fn as_debug(&self) -> &dyn std::fmt::Debug {
        self
    }
    fn manufacturer(&self) -> &str {
        "Yubico"
    }
    fn product(&self) -> &str {
        "YubiKey"
    }
    fn major(&self) -> u8 {
        5
    }
    fn minor(&self) -> u8 {
        7
    }
    fn is_present(&self) -> bool {
        true
    }
    fn buffer_size(&self) -> usize {
        4096
    }
    fn transmit<'a>(
        &self,
        command: &[u8],
        receive: &'a mut [u8],
        _timeout: Duration,
    ) -> Result<&'a [u8], Error> {
        self.commands.borrow_mut().push(command.to_vec());
        let key = [1u8; 24];
        let response = match (command[1], command[4]) {
            (INS_GET_METADATA, _) => response(&[0x01, 0x01, 0x03], STATUS_SUCCESS),
            (INS_AUTHENTICATE, 4) => {
                let challenge = crypt_management_block(
                    ManagementAlgorithm::TripleDes,
                    &key,
                    &[0x5a; 8],
                    Direction::Encrypt,
                )?;
                response(
                    &encode_tlv(0x7c, &encode_tlv(0x80, &challenge)?)?,
                    STATUS_SUCCESS,
                )
            }
            (INS_AUTHENTICATE, _) => {
                let host_tag = command
                    .windows(2)
                    .position(|window| window == [0x81, 0x08])
                    .ok_or(CKR_DATA_INVALID)?;
                let host = command
                    .get(host_tag + 2..host_tag + 10)
                    .ok_or(CKR_DATA_INVALID)?;
                let cryptogram = crypt_management_block(
                    ManagementAlgorithm::TripleDes,
                    &key,
                    host,
                    Direction::Encrypt,
                )?;
                response(
                    &encode_tlv(0x7c, &encode_tlv(0x82, &cryptogram)?)?,
                    STATUS_SUCCESS,
                )
            }
            _ => response(&[], 0x6d00),
        };
        receive[..response.len()].copy_from_slice(&response);
        Ok(&receive[..response.len()])
    }
}

#[test]
fn authenticates_the_piv_management_key_mutually() {
    let connector = ManagementConnector {
        commands: RefCell::new(Vec::new()),
    };
    Client
        .authenticate_management_key(&connector, &[1; 24])
        .unwrap();
    let commands = connector.commands.borrow();
    assert_eq!(&commands[0][..4], &[0, INS_GET_METADATA, 0, 0x9b]);
    assert_eq!(
        commands[1],
        [
            0,
            INS_AUTHENTICATE,
            ManagementAlgorithm::TripleDes as u8,
            0x9b,
            4,
            0x7c,
            2,
            0x80,
            0,
            0
        ]
    );
    assert_eq!(&commands[2][..4], &[0, INS_AUTHENTICATE, 0x03, 0x9b]);
    assert!(
        commands[2]
            .windows(4)
            .any(|window| window == [0x80, 8, 0x5a, 0x5a])
    );
}

#[test]
fn selects_piv_and_reads_version_and_serial() {
    let connector = ScriptedConnector::new(vec![
        response(&[], STATUS_SUCCESS),
        response(&[5, 7, 2], STATUS_SUCCESS),
        response(&0x01020304u32.to_be_bytes(), STATUS_SUCCESS),
    ]);
    let info = Client.select(&connector, &PIV_AID).unwrap();
    assert_eq!(
        info.version,
        Version {
            major: 5,
            minor: 7,
            patch: 2
        }
    );
    assert_eq!(info.serial, Some(0x01020304));
    assert_eq!(
        connector.commands.borrow()[0],
        [
            vec![0, 0xa4, 4, 0, PIV_AID.len() as u8],
            PIV_AID.to_vec(),
            vec![0],
        ]
        .concat()
    );
}

#[test]
fn pads_pin_and_reports_retry_failures() {
    let connector = ScriptedConnector::new(vec![response(&[], 0x63c2)]);
    let error = Client.verify_pin(&connector, b"123456").unwrap_err();
    assert!(matches!(error, Error::Generic(rv) if rv == CKR_PIN_INCORRECT as crate::CK_RV));
    assert_eq!(
        connector.commands.borrow()[0],
        [
            0, 0x20, 0, 0x80, 8, b'1', b'2', b'3', b'4', b'5', b'6', 0xff, 0xff, 0
        ]
    );
}

#[test]
fn sends_direct_deauthentication_without_selecting_another_applet() {
    let connector = ScriptedConnector::new(vec![response(&[], STATUS_SUCCESS)]);
    Client.deauthenticate_pin(&connector).unwrap();
    assert_eq!(
        connector.commands.borrow().as_slice(),
        [vec![0, INS_VERIFY, 0xff, 0x80]]
    );
}

#[test]
fn starts_management_authentication_and_leaves_its_challenge_pending_to_deauthenticate() {
    let connector = ScriptedConnector::new(vec![
        response(
            &[0x01, 0x01, ManagementAlgorithm::TripleDes as u8],
            STATUS_SUCCESS,
        ),
        response(
            &[
                0x7c, 0x0a, 0x80, 0x08, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a,
            ],
            STATUS_SUCCESS,
        ),
    ]);
    Client.deauthenticate_management_key(&connector).unwrap();
    let commands = connector.commands.borrow();
    assert_eq!(
        &commands[0][..4],
        &[0, INS_GET_METADATA, 0, MANAGEMENT_KEY_REFERENCE]
    );
    assert_eq!(
        &commands[1][..4],
        &[0, INS_AUTHENTICATE, 0x03, MANAGEMENT_KEY_REFERENCE]
    );
    assert!(commands[1].windows(2).any(|window| window == [0x80, 0]));
    assert_eq!(commands.len(), 2);
}

#[test]
fn changes_and_unblocks_piv_pin_references() {
    let connector = ScriptedConnector::new(vec![
        response(&[], STATUS_SUCCESS),
        response(&[], STATUS_SUCCESS),
        response(&[], STATUS_SUCCESS),
    ]);
    Client.change_pin(&connector, b"123456", b"654321").unwrap();
    Client
        .change_puk(&connector, b"12345678", b"87654321")
        .unwrap();
    Client
        .unblock_pin(&connector, b"87654321", b"123456")
        .unwrap();
    let commands = connector.commands.borrow();
    assert_eq!(&commands[0][..4], &[0, INS_CHANGE_REFERENCE, 0, 0x80]);
    assert_eq!(&commands[1][..4], &[0, INS_CHANGE_REFERENCE, 0, 0x81]);
    assert_eq!(&commands[2][..4], &[0, INS_RESET_RETRY, 0, 0x80]);
    assert_eq!(&commands[0][5..13], b"123456\xff\xff");
    assert_eq!(&commands[0][13..21], b"654321\xff\xff");
}

#[test]
fn rotates_the_management_key_without_changing_its_policy() {
    let connector = ScriptedConnector::new(vec![
        response(
            &[
                0x01,
                0x01,
                ManagementAlgorithm::Aes128 as u8,
                0x02,
                0x02,
                0,
                2,
            ],
            STATUS_SUCCESS,
        ),
        response(&[], STATUS_SUCCESS),
    ]);
    Client.set_management_key(&connector, &[0x22; 16]).unwrap();
    let commands = connector.commands.borrow();
    assert_eq!(&commands[0][..4], &[0, INS_GET_METADATA, 0, 0x9b]);
    assert_eq!(
        &commands[1][..5],
        &[0, INS_SET_MANAGEMENT_KEY, 0xff, 0xfe, 19]
    );
    assert_eq!(
        &commands[1][5..8],
        &[ManagementAlgorithm::Aes128 as u8, 0x9b, 16]
    );
    assert_eq!(&commands[1][8..24], &[0x22; 16]);
}

#[test]
fn follows_response_chaining_and_retries_wrong_le() {
    let connector = ScriptedConnector::new(vec![
        response(&[], 0x6c03),
        response(&[1, 2], 0x6101),
        response(&[3], STATUS_SUCCESS),
    ]);
    let data = Client
        .command(&connector, INS_GET_VERSION, 0, 0, &[])
        .unwrap();
    assert_eq!(data, [1, 2, 3]);
    assert_eq!(
        connector.commands.borrow()[1],
        [0, INS_GET_VERSION, 0, 0, 3]
    );
    assert_eq!(connector.commands.borrow()[2], [0, 0xc0, 0, 0, 1]);
}

#[test]
fn chains_large_general_authenticate_commands() {
    let connector = ScriptedConnector::new(vec![
        response(&[], STATUS_SUCCESS),
        response(
            &encode_tlv(0x7c, &encode_tlv(0x82, &[0x5a; 16]).unwrap()).unwrap(),
            STATUS_SUCCESS,
        ),
    ]);
    let output = Client
        .sign(
            &connector,
            Slot::Signature,
            Algorithm::Rsa2048,
            SignInput::Data(&[0x33; 256]),
            None,
        )
        .unwrap();
    assert_eq!(output, [0x5a; 16]);
    let commands = connector.commands.borrow();
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0][0], 0x10);
    assert_eq!(commands[0][1], INS_AUTHENTICATE);
    assert_eq!(commands[1][0], 0);
}

#[test]
fn ml_dsa_signing_encodes_context_and_hedging_options() {
    let mut connector = ScriptedConnector::new(vec![response(
        &encode_tlv(0x7c, &encode_tlv(0x82, &[0x5a; 8]).unwrap()).unwrap(),
        STATUS_SUCCESS,
    )]);
    connector.virtual_pqc = true;
    let options = PqcSignatureParameters {
        prehash: None,
        hedge_variant: CKH_DETERMINISTIC_REQUIRED as CK_HEDGE_TYPE,
        context: b"context".to_vec(),
    };
    assert_eq!(
        Client
            .sign(
                &connector,
                Slot::Signature,
                Algorithm::MlDsa44,
                SignInput::Data(b"message"),
                Some(&options),
            )
            .unwrap(),
        [0x5a; 8],
    );
    let command = &connector.commands.borrow()[0];
    assert!(
        command
            .windows(9)
            .any(|window| window == b"\x87\x07context")
    );
    assert!(
        command
            .windows(3)
            .any(|window| window == [0x89, 0x01, 0x03])
    );
}

#[test]
fn yubikit_ml_dsa_requests_omit_private_options() {
    for (context, expected) in [
        (&b""[..], &b"\x7c\x07\x82\x00\x81\x03msg"[..]),
        (&b"ctx"[..], &b"\x7c\x0c\x82\x00\x87\x03ctx\x81\x03msg"[..]),
    ] {
        let connector =
            ScriptedConnector::new(vec![response(&[0x7c, 3, 0x82, 1, 1], STATUS_SUCCESS)]);
        let options = PqcSignatureParameters {
            prehash: None,
            hedge_variant: CKH_HEDGE_PREFERRED as CK_HEDGE_TYPE,
            context: context.to_vec(),
        };
        Client
            .sign(
                &connector,
                Slot::Signature,
                Algorithm::MlDsa44,
                SignInput::Data(b"msg"),
                Some(&options),
            )
            .unwrap();
        let command = &connector.commands.borrow()[0];
        assert_eq!(&command[..5], &[0, 0x87, 0xe2, 0x9c, expected.len() as u8]);
        assert_eq!(&command[5..5 + expected.len()], expected);
    }
}

#[test]
fn pure_ml_dsa_distinguishes_external_mu_from_a_64_byte_message() {
    let connector =
        ScriptedConnector::new(vec![response(&[0x7c, 3, 0x82, 1, 1], STATUS_SUCCESS); 2]);
    let options = PqcSignatureParameters {
        prehash: None,
        hedge_variant: CKH_HEDGE_PREFERRED as _,
        context: b"ctx".to_vec(),
    };
    let bytes = [0xa5; 64];
    for input in [SignInput::Data(&bytes), SignInput::ExternalMu(&bytes)] {
        Client
            .sign(
                &connector,
                Slot::Signature,
                Algorithm::MlDsa65,
                input,
                Some(&options),
            )
            .unwrap();
    }
    let commands = connector.commands.borrow();
    assert_eq!(&commands[0][5..16], b"\x7c\x49\x82\x00\x87\x03ctx\x81\x40");
    assert_eq!(
        &commands[1][..11],
        &[0, 0x87, 0xe3, 0x9c, 70, 0x7c, 68, 0x82, 0, 0x88, 64]
    );
    assert_eq!(&commands[1][11..75], &bytes);
}

#[test]
fn hash_ml_dsa_uses_only_yubikit_external_mu_on_standard_cards() {
    let connector = ScriptedConnector::new(vec![response(&[0x7c, 3, 0x82, 1, 1], STATUS_SUCCESS)]);
    let public = [0x42; 1312];
    let mut options = PqcSignatureParameters {
        prehash: software_key_core::post_quantum::MlDsaPrehash::from_id(1),
        hedge_variant: CKH_HEDGE_PREFERRED as _,
        context: b"ctx".to_vec(),
    };
    let sign = |params: &PqcSignatureParameters, digest: &[u8], pk: Option<&[u8]>| {
        let mu = pk
            .map(|public| {
                params.prehash_mu(
                    software_key_core::post_quantum::MlDsaParameterSet::MlDsa44,
                    public,
                    digest,
                )
            })
            .transpose()?;
        Client.sign(
            &connector,
            Slot::Signature,
            Algorithm::MlDsa44,
            match &mu {
                Some(mu) => SignInput::ExternalMu(mu),
                None => SignInput::Data(digest),
            },
            Some(params),
        )
    };
    let digest = [0x33; 32];
    assert!(sign(&options, &digest, None).is_err());
    assert!(sign(&options, &digest, Some(&public[1..])).is_err());
    assert!(sign(&options, &digest[1..], Some(&public)).is_err());
    for hedge in [CKH_DETERMINISTIC_REQUIRED, CKH_HEDGE_REQUIRED] {
        options.hedge_variant = hedge as _;
        assert!(
            matches!(sign(&options, &digest, Some(&public)), Err(Error::Generic(rv)) if rv == CKR_MECHANISM_PARAM_INVALID as crate::CK_RV)
        );
    }
    assert!(connector.commands.borrow().is_empty());
    options.hedge_variant = CKH_HEDGE_PREFERRED as _;
    sign(&options, &digest, Some(&public)).unwrap();
    // Independent hashlib.shake_256 vector for tr || 01 || 03 || ctx || DER(SHA-256) || digest.
    let mu = [
        0xfb, 0xbc, 0x9d, 0x21, 0x8e, 0x7d, 0x63, 0x78, 0x5b, 0xb3, 0xec, 0x2f, 0xef, 0x19, 0xe7,
        0x5c, 0x40, 0x44, 0x03, 0xca, 0x8b, 0x23, 0x5f, 0x84, 0xdb, 0xfb, 0x98, 0xa3, 0x36, 0x71,
        0xcf, 0x59, 0xe8, 0x30, 0xae, 0x0f, 0x83, 0x4e, 0x12, 0xb1, 0x24, 0xb3, 0x68, 0x80, 0x56,
        0x55, 0xd7, 0x19, 0xcd, 0xbe, 0xa5, 0xb8, 0xae, 0x8b, 0x9f, 0xa8, 0xf0, 0x17, 0x0c, 0xfa,
        0xde, 0x17, 0x19, 0x0b,
    ];
    let commands = connector.commands.borrow();
    assert_eq!(commands.len(), 1);
    assert_eq!(
        &commands[0][..11],
        &[0, 0x87, 0xe2, 0x9c, 70, 0x7c, 68, 0x82, 0, 0x88, 64]
    );
    assert_eq!(&commands[0][11..75], &mu);
}

#[test]
fn physical_piv_rejects_expanded_pqc_import_before_transmission() {
    let connector = ScriptedConnector::new(vec![]);
    let key = PrivateKeyImport {
        algorithm: Algorithm::MlDsa44,
        components: vec![(IMPORT_PQ_EXPANDED, Zeroizing::new(vec![0; 2560]))],
        public_key: MetadataPublicKey::Raw(vec![0; 1312]),
    };
    assert!(
        matches!(Client.import_private_key(&connector, Slot::Signature, &key, 0, 0), Err(Error::Generic(rv)) if rv == crate::CKR_ATTRIBUTE_VALUE_INVALID as crate::CK_RV)
    );
    assert!(connector.commands.borrow().is_empty());
}

#[test]
fn yubikit_ml_kem_ciphertext_uses_tag_86() {
    let mut responses = vec![response(&[], STATUS_SUCCESS); 3];
    responses.push(response(
        &[&[0x7c, 34, 0x82, 32][..], &[7; 32]].concat(),
        STATUS_SUCCESS,
    ));
    let connector = ScriptedConnector::new(responses);
    let secret = Client
        .decapsulate(
            &connector,
            Slot::KeyManagement,
            Algorithm::MlKem512,
            &[1; 768],
        )
        .unwrap();
    assert_eq!(secret, [7; 32]);
    assert_eq!(
        &connector.commands.borrow()[0][5..15],
        &[0x7c, 0x82, 3, 6, 0x82, 0, 0x86, 0x82, 3, 0]
    );
}

#[test]
fn parses_yubikit_pq_public_key_metadata() {
    for (algorithm, length, tag) in [
        (Algorithm::MlDsa44, 1312, 0x87),
        (Algorithm::MlDsa65, 1952, 0x87),
        (Algorithm::MlDsa87, 2592, 0x87),
        (Algorithm::MlKem512, 800, 0x88),
        (Algorithm::MlKem768, 1184, 0x88),
        (Algorithm::MlKem1024, 1568, 0x88),
    ] {
        let mut encoded = encode_tlv(tag, &vec![0x42; length]).unwrap();
        assert!(
            matches!(parse_metadata_public_key(algorithm, &encoded).unwrap(), MetadataPublicKey::Raw(key) if key.len() == length)
        );
        encoded[0] = if tag == 0x87 { 0x88 } else { 0x87 };
        assert!(parse_metadata_public_key(algorithm, &encoded).is_err());
    }
}

#[test]
fn parses_metadata_and_certificate_objects() {
    let metadata = [0x01, 0x01, 0x11, 0x02, 0x02, 0x02, 0x03, 0x03, 0x01, 0x01];
    let gzip_certificate = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x33, 0x60, 0x64, 0x00, 0x00,
        0xc3, 0x0d, 0x31, 0xc2, 0x03, 0x00, 0x00, 0x00,
    ];
    let certificate_object = encode_tlv(
        0x53,
        &[
            encode_tlv(0x70, &gzip_certificate).unwrap(),
            encode_tlv(0x71, &[CERTIFICATE_GZIP]).unwrap(),
            encode_tlv(0xfe, &[]).unwrap(),
        ]
        .concat(),
    )
    .unwrap();
    let connector = ScriptedConnector::new(vec![
        response(&metadata, STATUS_SUCCESS),
        response(&certificate_object, STATUS_SUCCESS),
    ]);
    let parsed = Client.metadata(&connector, Slot::Authentication).unwrap();
    assert_eq!(parsed.algorithm, Some(0x11));
    assert_eq!(parsed.pin_policy, Some(2));
    assert_eq!(parsed.touch_policy, Some(3));
    assert_eq!(parsed.origin, Some(1));
    let certificate_data = Client
        .get_data(&connector, Slot::Authentication.certificate_object())
        .unwrap();
    assert_eq!(
        decode_certificate_object(&certificate_data).unwrap(),
        [0x30, 0x01, 0x00]
    );
}

#[test]
fn encodes_piv_certificates_with_the_smallest_standard_representation() {
    let compressible = vec![0x30; 512];
    let compressed_object = encode_certificate_object(&compressible).unwrap();
    let compressed_fields = parse_tlvs(&compressed_object).unwrap();
    assert_eq!(
        field(&compressed_fields, 0x71),
        Some(&[CERTIFICATE_GZIP][..])
    );
    let gzip = field(&compressed_fields, 0x70).unwrap();
    assert_eq!(&gzip[..3], &[0x1f, 0x8b, 0x08]);
    assert_eq!(gzip[8], 2, "GZIP XFL must indicate maximum compression");
    assert_eq!(field(&compressed_fields, 0xfe), Some(&[][..]));
    assert_eq!(
        decode_certificate_object(&compressed_object).unwrap(),
        compressible
    );

    let short = [0x30, 0x01, 0x00];
    let uncompressed_object = encode_certificate_object(&short).unwrap();
    let uncompressed_fields = parse_tlvs(&uncompressed_object).unwrap();
    assert_eq!(field(&uncompressed_fields, 0x70), Some(short.as_slice()));
    assert_eq!(
        field(&uncompressed_fields, 0x71),
        Some(&[CERTIFICATE_UNCOMPRESSED][..])
    );
    assert_eq!(
        decode_certificate_object(&uncompressed_object).unwrap(),
        short
    );
}

#[test]
fn rejects_invalid_or_excessive_piv_certificate_compression() {
    let invalid_flag = [
        encode_tlv(0x70, &[1]).unwrap(),
        encode_tlv(0x71, &[2]).unwrap(),
        encode_tlv(0xfe, &[]).unwrap(),
    ]
    .concat();
    assert!(decode_certificate_object(&invalid_flag).is_err());

    let invalid_lrc = [
        encode_tlv(0x70, &[1]).unwrap(),
        encode_tlv(0x71, &[CERTIFICATE_UNCOMPRESSED]).unwrap(),
        encode_tlv(0xfe, &[0]).unwrap(),
    ]
    .concat();
    assert!(decode_certificate_object(&invalid_lrc).is_err());

    let oversized = vec![0; MAX_DECOMPRESSED_CERTIFICATE_SIZE + 1];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&oversized).unwrap();
    let oversized_gzip = encoder.finish().unwrap();
    let oversized_object = [
        encode_tlv(0x70, &oversized_gzip).unwrap(),
        encode_tlv(0x71, &[CERTIFICATE_GZIP]).unwrap(),
        encode_tlv(0xfe, &[]).unwrap(),
    ]
    .concat();
    assert!(decode_certificate_object(&oversized_object).is_err());
}

#[test]
fn reads_real_world_zlib_compressed_piv_certificates() {
    let zlib_certificate = [
        0x78, 0x9c, 0x33, 0x60, 0x64, 0x00, 0x00, 0x00, 0x95, 0x00, 0x32,
    ];
    let zlib_object = [
        encode_tlv(0x70, &zlib_certificate).unwrap(),
        encode_tlv(0x71, &[CERTIFICATE_GZIP]).unwrap(),
        encode_tlv(0xfe, &[]).unwrap(),
    ]
    .concat();
    assert_eq!(
        decode_certificate_object(&zlib_object).unwrap(),
        [0x30, 0x01, 0x00]
    );

    let netid_certificate = [
        0x01, 0x00, 0x03, 0x00, 0x78, 0x9c, 0x33, 0x60, 0x64, 0x00, 0x00, 0x00, 0x95, 0x00, 0x32,
    ];
    let netid_object = [
        encode_tlv(0x70, &netid_certificate).unwrap(),
        encode_tlv(0x71, &[CERTIFICATE_GZIP]).unwrap(),
        encode_tlv(0xfe, &[]).unwrap(),
    ]
    .concat();
    assert_eq!(
        decode_certificate_object(&netid_object).unwrap(),
        [0x30, 0x01, 0x00]
    );

    let mut wrong_length = netid_certificate;
    wrong_length[2] = 4;
    let wrong_length_object = [
        encode_tlv(0x70, &wrong_length).unwrap(),
        encode_tlv(0x71, &[CERTIFICATE_GZIP]).unwrap(),
        encode_tlv(0xfe, &[]).unwrap(),
    ]
    .concat();
    assert!(decode_certificate_object(&wrong_length_object).is_err());
}

#[test]
fn parses_metadata_public_key_by_algorithm() {
    let rsa = parse_metadata_public_key(
        Algorithm::Rsa2048,
        &[0x81, 0x03, 0x01, 0x02, 0x03, 0x82, 0x03, 0x01, 0x00, 0x01],
    )
    .unwrap();
    assert_eq!(
        rsa,
        MetadataPublicKey::Rsa {
            modulus: vec![1, 2, 3],
            exponent: vec![1, 0, 1],
        }
    );
    assert_eq!(
        parse_metadata_public_key(Algorithm::EccP256, &[0x86, 0x03, 0x04, 1, 2]).unwrap(),
        MetadataPublicKey::Ec(vec![0x04, 1, 2])
    );
    assert_eq!(
        parse_metadata_public_key(Algorithm::X25519, &[0x86, 0x02, 1, 2]).unwrap(),
        MetadataPublicKey::Raw(vec![1, 2])
    );
}

#[test]
fn parses_attestation_usage_policy_metadata() {
    let oid = encode_tlv(0x06, YUBICO_PIV_USAGE_POLICY_OID).unwrap();
    let policy = encode_tlv(0x04, &[2, 3]).unwrap();
    let extension = encode_tlv(0x30, &[oid, policy].concat()).unwrap();
    let certificate = encode_tlv(0x30, &extension).unwrap();

    let metadata = parse_attestation_metadata(&certificate).unwrap();
    assert_eq!(metadata.pin_policy, Some(2));
    assert_eq!(metadata.touch_policy, Some(3));
    assert_eq!(metadata.origin, Some(1));
}

#[test]
fn enumerates_all_piv_slots_and_certificate_objects() {
    assert_eq!(Slot::all().len(), 25);
    assert_eq!(Slot::Authentication.certificate_object(), 0x5f_c105);
    assert_eq!(Slot::Retired1.certificate_object(), 0x5f_c10d);
    assert_eq!(Slot::Retired20.certificate_object(), 0x5f_c120);
    assert_eq!(Slot::Attestation.certificate_object(), 0x5f_ff01);
    assert_eq!(Slot::Authentication.cka_id(), 1);
    assert_eq!(Slot::Signature.cka_id(), 2);
    assert_eq!(Slot::Retired1.cka_id(), 5);
    assert_eq!(Slot::Retired20.cka_id(), 24);
    assert_eq!(Slot::Attestation.cka_id(), 25);
    assert_eq!(Slot::from_cka_id(2), Some(Slot::Signature));
}

#[test]
fn restricts_general_data_writes_to_piv_and_vendor_objects() {
    assert!(data_object_allowed(0x5f_c102));
    assert!(data_object_allowed(0x5f_ff10));
    assert!(data_object_allowed(0x5f_ff01));
    assert!(data_object_allowed(Slot::Signature.certificate_object()));
    assert_eq!(data_object_name(0x5f_c102), "Cardholder Unique Identifier");
    assert_eq!(data_object_name(0x5f_ff10), "PIV data 5FFF10");
}

#[test]
fn maps_all_ykcs11_piv_data_identifiers_and_oids() {
    assert_eq!(DATA_OBJECTS.len(), 37);
    for (index, mapping) in DATA_OBJECTS.iter().enumerate() {
        assert_eq!(mapping.cka_id as usize, index + 1);
        assert_eq!(data_object_mapping(mapping.object_id), Some(mapping));
        assert_eq!(data_object_mapping_by_cka_id(mapping.cka_id), Some(mapping));
        let oid = data_object_oid(mapping).unwrap();
        assert_eq!(data_object_mapping_by_oid(&oid), Some(mapping));
        if let Some(slot) = mapping.slot {
            assert_eq!(slot.cka_id(), mapping.cka_id);
            assert_eq!(slot.certificate_object(), mapping.object_id);
        }
    }
    assert_eq!(
        data_object_oid(data_object_mapping(0x5f_c105).unwrap()).unwrap(),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x07, 0x02, 0x01, 0x01]
    );
    assert_eq!(
        data_object_oid(data_object_mapping(0x5f_c102).unwrap()).unwrap(),
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x07, 0x02, 0x30, 0x00]
    );
}

#[test]
fn requests_dynamic_attestation_certificate() {
    let connector = ScriptedConnector::new(vec![response(&[0x30, 0x00], STATUS_SUCCESS)]);
    assert_eq!(
        Client.attestation(&connector, Slot::Signature).unwrap(),
        [0x30, 0x00]
    );
    assert_eq!(
        connector.commands.borrow()[0],
        [0, INS_ATTEST, Slot::Signature as u8, 0, 0]
    );
}

#[test]
fn generates_a_piv_key_pair_with_requested_policies() {
    let public_key = encode_tlv(0x86, &[0x04; 65]).unwrap();
    let response_data = encode_tlv(0x7f49, &public_key).unwrap();
    let connector = ScriptedConnector::new(vec![response(&response_data, STATUS_SUCCESS)]);
    assert_eq!(
        Client
            .generate_key_pair(&connector, Slot::Signature, Algorithm::EccP256, 3, 2,)
            .unwrap(),
        MetadataPublicKey::Ec(vec![0x04; 65])
    );
    assert_eq!(
        connector.commands.borrow()[0],
        [
            0,
            INS_GENERATE_ASYMMETRIC,
            0,
            Slot::Signature as u8,
            11,
            0xac,
            9,
            0x80,
            1,
            Algorithm::EccP256 as u8,
            0xaa,
            1,
            3,
            0xab,
            1,
            2,
            0
        ]
    );
}

#[test]
fn imports_private_keys_using_the_documented_component_tags() {
    let connector = ScriptedConnector::new(vec![response(&[], STATUS_SUCCESS)]);
    let key = PrivateKeyImport {
        algorithm: Algorithm::Ed25519,
        components: vec![(0x07, Zeroizing::new(vec![0x44; 32]))],
        public_key: MetadataPublicKey::Raw(vec![0x55; 32]),
    };
    Client
        .import_private_key(&connector, Slot::Authentication, &key, 2, 3)
        .unwrap();
    let command = &connector.commands.borrow()[0];
    assert_eq!(
        &command[..5],
        &[
            0,
            INS_IMPORT_KEY,
            Algorithm::Ed25519 as u8,
            Slot::Authentication as u8,
            40
        ]
    );
    assert_eq!(
        &command[5..39],
        &[&[0x07, 0x20][..], &[0x44; 32][..]].concat()
    );
    assert_eq!(&command[39..45], &[0xaa, 1, 2, 0xab, 1, 3]);
}

#[test]
fn writes_piv_data_objects_with_tag_list_and_value_wrappers() {
    let connector = ScriptedConnector::new(vec![response(&[], STATUS_SUCCESS)]);
    Client
        .put_data(
            &connector,
            Slot::Authentication.certificate_object(),
            &[1, 2, 3],
        )
        .unwrap();
    assert_eq!(
        connector.commands.borrow()[0],
        [
            0,
            INS_PUT_DATA,
            0x3f,
            0xff,
            10,
            0x5c,
            3,
            0x5f,
            0xc1,
            0x05,
            0x53,
            3,
            1,
            2,
            3,
            0
        ]
    );
}

#[test]
fn deletes_piv_keys_and_certificates_on_hardware() {
    let connector = ScriptedConnector::new(vec![
        response(&[], STATUS_SUCCESS),
        response(&[], STATUS_SUCCESS),
        response(&[], STATUS_SUCCESS),
    ]);
    Client
        .move_key(&connector, Slot::Authentication, Slot::Signature)
        .unwrap();
    Client.delete_key(&connector, Slot::Signature).unwrap();
    Client
        .delete_certificate(&connector, Slot::Signature)
        .unwrap();
    let commands = connector.commands.borrow();
    assert_eq!(
        commands[1],
        [0, INS_MOVE_KEY, 0xff, Slot::Signature as u8, 0]
    );
    assert_eq!(
        commands[0],
        [
            0,
            INS_MOVE_KEY,
            Slot::Signature as u8,
            Slot::Authentication as u8,
            0
        ]
    );
    assert_eq!(&commands[2][..4], &[0, INS_PUT_DATA, 0x3f, 0xff]);
    assert!(commands[2].ends_with(&[0x53, 0, 0]));
}

#[test]
fn performs_x25519_key_agreement_with_general_authenticate() {
    let response_data = encode_tlv(0x7c, &encode_tlv(0x82, &[0xa5; 32]).unwrap()).unwrap();
    let connector = ScriptedConnector::new(vec![response(&response_data, STATUS_SUCCESS)]);
    assert_eq!(
        Client
            .decipher(
                &connector,
                Slot::CardAuthentication,
                Algorithm::X25519,
                &[0x11; 32],
            )
            .unwrap(),
        [0xa5; 32]
    );
    let command = &connector.commands.borrow()[0];
    assert_eq!(&command[..4], &[0, INS_AUTHENTICATE, 0xe1, 0x9e]);
    assert!(command.windows(2).any(|window| window == [0x85, 0x20]));
}

#[test]
fn rejects_noncanonical_and_truncated_tlvs() {
    assert!(parse_tlvs(&[0x53, 0x81, 0x01, 0]).is_err());
    assert!(parse_tlvs(&[0x53, 2, 0]).is_err());
    assert!(parse_tlvs(&[0x5f, 0x80, 0]).is_err());
}
