use p12_keystore::{EncryptionAlgorithm, KeyStore, MacAlgorithm, Pkcs12ImportPolicy};
#[cfg(feature = "pbes1")]
use p12_keystore::{Pkcs12Limits, error::Error};

const PBES1_KEYSTORE: &[u8] = include_bytes!("../tests/assets/pbes1-keystore.p12");
const PBES2_KEYSTORE: &[u8] = include_bytes!("../tests/assets/pbes2-keystore.p12");
const PBES1_TRUSTSTORE: &[u8] = include_bytes!("../tests/assets/pbes1-truststore.p12");
const PBES2_TRUSTSTORE: &[u8] = include_bytes!("../tests/assets/pbes2-truststore.p12");
const PFX_TRUSTSTORE: &[u8] = include_bytes!("../tests/assets/pfx-ed25519.pfx");
const CLEAR_TWOCERT: &[u8] = include_bytes!("../tests/assets/clear_twocert.p12");
// From pyca/cryptography vectors (cert-key-aes256cbc.p12): PBKDF2 params omit the PRF, defaulting to HMAC-SHA1
const PBES2_DEFAULT_PRF_KEYSTORE: &[u8] = include_bytes!("../tests/assets/pbes2-default-prf-keystore.p12");
// From pyca/cryptography vectors (no-password.p12): MAC and RC2-40/3DES bags keyed with a zero-length
// password instead of the RFC 7292 two-byte NULL terminator, as OpenSSL does for a NULL password
const ZERO_LENGTH_PASSWORD_KEYSTORE: &[u8] = include_bytes!("../tests/assets/zero-length-password.p12");

const PASSWORD: &str = "changeit";
const ITERATIONS: u32 = 1000;

fn common_read_test(pkcs12: &[u8]) {
    let keystore = KeyStore::from_pkcs12(pkcs12, PASSWORD, Pkcs12ImportPolicy::Strict).unwrap();

    for e in keystore.entries() {
        println!("{}: {:#?}", e.0, e.1);
    }
}

fn common_write_test(
    name: &str,
    pkcs12: &[u8],
    enc_alg: EncryptionAlgorithm,
    enc_iterations: u32,
    mac_alg: MacAlgorithm,
    mac_iterations: u32,
) {
    let keystore = KeyStore::from_pkcs12(pkcs12, PASSWORD, Pkcs12ImportPolicy::Strict).unwrap();

    let data = keystore
        .writer(PASSWORD)
        .encryption_algorithm(enc_alg)
        .encryption_iterations(enc_iterations)
        .mac_algorithm(mac_alg)
        .mac_iterations(mac_iterations)
        .write()
        .expect(name);

    //std::fs::write(format!("/tmp/{name}.p12"), &data).unwrap();
    KeyStore::from_pkcs12(&data, PASSWORD, Pkcs12ImportPolicy::Strict).expect(name);
}

#[test]
fn test_parse_pbes1_keystore() {
    common_read_test(PBES1_KEYSTORE);
}

#[test]
fn test_parse_pbes2_keystore() {
    common_read_test(PBES2_KEYSTORE);
}

#[test]
fn test_parse_pbes1_truststore() {
    common_read_test(PBES1_TRUSTSTORE);
}

#[test]
fn test_parse_pbes2_truststore() {
    common_read_test(PBES2_TRUSTSTORE);
}

#[test]
fn test_parse_pbes2_default_prf_keystore() {
    let keystore =
        KeyStore::from_pkcs12(PBES2_DEFAULT_PRF_KEYSTORE, "cryptography", Pkcs12ImportPolicy::Strict).unwrap();

    let (_, key_chain) = keystore.private_key_chain().expect("private key chain must be present");
    assert!(!key_chain.key().as_der().is_empty());
    assert_eq!(1, key_chain.certs().len());
}

#[test]
fn test_parse_clear_twocerts_bundle() {
    let keystore = KeyStore::from_pkcs12(CLEAR_TWOCERT, "", Pkcs12ImportPolicy::Raw).unwrap();

    for e in keystore.entries() {
        println!("{}: {:#?}", e.0, e.1)
    }

    assert_eq!(
        3,
        keystore.entries().len(),
        "both certificates must be present + the key"
    );
}

#[test]
fn test_parse_self_signed_pfx() {
    let keystore = KeyStore::from_pkcs12(PFX_TRUSTSTORE, PASSWORD, Pkcs12ImportPolicy::Strict).unwrap();

    for e in keystore.entries() {
        println!("{}: {:#?}", e.0, e.1)
    }

    let key_chain = keystore.private_key_chain().unwrap().1;

    assert_eq!(
        1,
        key_chain.certs().len(),
        "self-signed certificates must not be duplicated"
    );
}

#[test]
fn test_write_pbes1_3des_keystore() {
    common_write_test(
        "3des-sha1",
        PBES1_KEYSTORE,
        EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
        ITERATIONS,
        MacAlgorithm::HmacSha1,
        ITERATIONS,
    );
    common_write_test(
        "3des-sha256",
        PBES1_KEYSTORE,
        EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
        ITERATIONS,
        MacAlgorithm::HmacSha256,
        ITERATIONS,
    );
}

#[test]
fn test_write_pbes1_40rc2_keystore() {
    common_write_test(
        "40rc2-sha1",
        PBES1_KEYSTORE,
        EncryptionAlgorithm::PbeWithShaAnd40BitRc4Cbc,
        ITERATIONS,
        MacAlgorithm::HmacSha1,
        ITERATIONS,
    );

    common_write_test(
        "40rc2-sha256",
        PBES1_KEYSTORE,
        EncryptionAlgorithm::PbeWithShaAnd40BitRc4Cbc,
        ITERATIONS,
        MacAlgorithm::HmacSha256,
        ITERATIONS,
    );
}

#[test]
fn test_write_pbes2_keystore() {
    common_write_test(
        "aes256-sha1",
        PBES2_KEYSTORE,
        EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
        ITERATIONS,
        MacAlgorithm::HmacSha1,
        ITERATIONS,
    );

    common_write_test(
        "aes256-sha256",
        PBES2_KEYSTORE,
        EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
        ITERATIONS,
        MacAlgorithm::HmacSha256,
        ITERATIONS,
    );
}

#[test]
fn test_write_pbes1_3des_truststore() {
    common_write_test(
        "3des-sha1",
        PBES1_TRUSTSTORE,
        EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
        ITERATIONS,
        MacAlgorithm::HmacSha1,
        ITERATIONS,
    );
    common_write_test(
        "3des-sha256",
        PBES1_TRUSTSTORE,
        EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
        ITERATIONS,
        MacAlgorithm::HmacSha256,
        ITERATIONS,
    );
}

#[test]
fn test_write_pbes1_40rc2_truststore() {
    common_write_test(
        "40rc2-sha1",
        PBES1_TRUSTSTORE,
        EncryptionAlgorithm::PbeWithShaAnd40BitRc4Cbc,
        ITERATIONS,
        MacAlgorithm::HmacSha1,
        ITERATIONS,
    );

    common_write_test(
        "40rc2-sha256",
        PBES1_TRUSTSTORE,
        EncryptionAlgorithm::PbeWithShaAnd40BitRc4Cbc,
        ITERATIONS,
        MacAlgorithm::HmacSha256,
        ITERATIONS,
    );
}

#[test]
fn test_write_pbes2_truststore() {
    common_write_test(
        "aes256-sha1",
        PBES2_TRUSTSTORE,
        EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
        ITERATIONS,
        MacAlgorithm::HmacSha1,
        ITERATIONS,
    );

    common_write_test(
        "aes256-sha256",
        PBES2_TRUSTSTORE,
        EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
        ITERATIONS,
        MacAlgorithm::HmacSha256,
        ITERATIONS,
    );
}

#[cfg(feature = "pbes1")]
#[test]
fn test_zero_length_empty_password() {
    let keystore = KeyStore::from_pkcs12(ZERO_LENGTH_PASSWORD_KEYSTORE, "", Pkcs12ImportPolicy::Strict).unwrap();
    let (_, chain) = keystore.private_key_chain().unwrap();
    assert_eq!(chain.certs().len(), 1);

    assert!(KeyStore::from_pkcs12(ZERO_LENGTH_PASSWORD_KEYSTORE, "x", Pkcs12ImportPolicy::Strict).is_err());

    let mut tampered = ZERO_LENGTH_PASSWORD_KEYSTORE.to_vec();
    let last = tampered.len() - 1;
    tampered[last - 20] ^= 1;
    assert!(KeyStore::from_pkcs12(&tampered, "", Pkcs12ImportPolicy::Strict).is_err());
}

#[test]
fn test_rfc_empty_password_round_trip() {
    let keystore = KeyStore::from_pkcs12(PBES2_KEYSTORE, PASSWORD, Pkcs12ImportPolicy::Strict).unwrap();
    let data = keystore.writer("").write().unwrap();
    let keystore = KeyStore::from_pkcs12(&data, "", Pkcs12ImportPolicy::Strict).unwrap();
    assert!(keystore.private_key_chain().is_some());
}

#[cfg(feature = "pbes1")]
#[test]
fn both_empty_password_attempts_share_the_limits() {
    let import = |cost| {
        KeyStore::from_pkcs12_with_limits(
            ZERO_LENGTH_PASSWORD_KEYSTORE,
            "",
            Pkcs12ImportPolicy::Strict,
            &Pkcs12Limits::default().max_kdf_cost(cost),
        )
    };

    // One MAC iteration in each attempt, then 2,048 iterations of RC2 and of
    // Triple DES (charged 1.5 times) in the second.
    let cost = 2 + 2048 + 3072;
    assert_eq!(import(cost).unwrap().entries_len(), 1);
    // The error of the second attempt is reported, not the MAC error of the first.
    for cost in [0, 1, cost - 1] {
        assert!(matches!(import(cost), Err(Error::InvalidParameters)));
    }
}
