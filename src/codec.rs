use cms::{
    cert::x509::{
        attr::{Attribute, AttributeValue, Attributes},
        spki::AlgorithmIdentifierOwned,
    },
    content_info::{CmsVersion, ContentInfo},
    encrypted_data::EncryptedData,
    enveloped_data::EncryptedContentInfo,
};
use der::{
    Any, Decode, Encode, Sequence,
    asn1::{BmpString, ContextSpecific, ObjectIdentifier, OctetString, OctetStringRef, SetOfVec},
};
use hmac::{KeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use pkcs5::pbes2;
use pkcs12::{
    CertBag, DigestInfo, MacData, kdf,
    pbe_params::EncryptedPrivateKeyInfo,
    safe_bag::{Pkcs8Version, PrivateKeyInfo, SafeBag, SafeContents},
};
use rand::random;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
#[cfg(feature = "pbes1")]
use {
    crate::pbes1::{PbeMode, Pbes1},
    der::{Reader, SliceReader, SliceWriter},
};

pub(crate) use crate::{
    Result,
    cert::Certificate,
    error::Error,
    keychain::{LocalKeyId, PrivateKey, PrivateKeyChain},
    keystore::{EncryptionAlgorithm, MacAlgorithm},
    limits::KdfBudget,
    oid,
    secret::{Secret, SecretKeyType},
};

pub(crate) use crate::archive::{
    CertificateBag as ParsedCertificate, Pkcs12Archive as ParsedAuthSafe, PrivateKeyBag as ParsedKeyChain,
    SecretBag as ParsedSecret,
};

pub(crate) const MAX_MAC_ITERATIONS: i32 = 1_000_000;
const MAX_KDF_ITERATIONS: i32 = 1_000_000;

// Marker local key id for a secret bag that carries none. RFC 7292 makes bag
// attributes optional, and Java's PKCS12KeyStore keeps such a bag by
// substituting its own id, so the key is retained instead of dropped.
const SECRET_BAG_WITHOUT_LOCAL_KEY_ID: &str = "00";

// Cap on scrypt effective memory cost (128 * N * r). 1 GiB.
const MAX_SCRYPT_MEMORY_BYTES: u64 = 1 << 30;

// Cap on scrypt parallelism p.
const MAX_SCRYPT_PARALLELISM: u16 = 16;

// Smallest PBMAC1 key that is accepted, as recommended in RFC 9879 section 9.
const MIN_PBMAC1_KEY_LEN: u16 = 20;

/// PBMAC1-params (RFC 8018 A.5)
#[derive(Clone, Debug, PartialEq, Eq, Sequence)]
struct Pbmac1Params {
    key_derivation_func: pbes2::Kdf,
    message_auth_scheme: AlgorithmIdentifierOwned,
}

fn scrypt_within_limits(params: &pkcs5::pbes2::ScryptParams) -> bool {
    if params.parallelization > MAX_SCRYPT_PARALLELISM {
        return false;
    }
    match 128u64
        .checked_mul(params.cost_parameter)
        .and_then(|value| value.checked_mul(u64::from(params.block_size)))
    {
        Some(memory) => memory <= MAX_SCRYPT_MEMORY_BYTES,
        None => false,
    }
}

/// A password used to decode a PKCS#12 archive.
///
/// RFC 7292 B.1 encodes the password as a BMPString with a two-byte NULL terminator,
/// so an empty password is `00 00`. Some implementations (OpenSSL with a NULL password)
/// use a zero-length byte string instead; `ZeroLength` represents that form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Password<'a> {
    Text(&'a str),
    ZeroLength,
}

impl<'a> From<&'a str> for Password<'a> {
    fn from(password: &'a str) -> Self {
        Password::Text(password)
    }
}

impl Password<'_> {
    /// Password bytes for PBES2 (PBKDF2/scrypt), which takes the raw UTF-8 octets.
    pub(crate) fn as_utf8(&self) -> &[u8] {
        match self {
            Password::Text(password) => password.as_bytes(),
            Password::ZeroLength => &[],
        }
    }

    /// Derive a key with the PKCS#12 KDF (RFC 7292 Appendix B).
    pub(crate) fn derive_key<D>(
        &self,
        salt: &[u8],
        id: kdf::Pkcs12KeyType,
        rounds: i32,
        key_len: usize,
    ) -> Result<Vec<u8>>
    where
        D: hmac::digest::Digest + hmac::digest::FixedOutputReset + hmac::digest::block_api::BlockSizeUser,
    {
        Ok(match self {
            Password::Text(password) => kdf::derive_key_utf8::<D>(password, salt, id, rounds, key_len)?,
            Password::ZeroLength => kdf::derive_key::<D>(&[], salt, id, rounds, key_len)?,
        })
    }
}

macro_rules! verify_traditional_mac {
    ($digest:ty, $mac_data:expr, $password:expr, $data:expr) => {{
        let mac_data = $mac_data;
        let key = $password.derive_key::<$digest>(
            mac_data.mac_salt.as_bytes(),
            kdf::Pkcs12KeyType::Mac,
            mac_data.iterations,
            <$digest as hmac::digest::OutputSizeUser>::output_size(),
        )?;
        let mut mac = hmac::Hmac::<$digest>::new_from_slice(&key).map_err(|_| Error::InvalidLength)?;
        mac.update($data);
        mac.verify_slice(mac_data.mac.digest.as_bytes())?;
        Ok(())
    }};
}

macro_rules! compute_traditional_mac {
    ($digest:ty, $data:expr, $iterations:expr, $password:expr) => {{
        let salt: [u8; 8] = random();
        let key = kdf::derive_key_utf8::<$digest>(
            $password,
            &salt,
            kdf::Pkcs12KeyType::Mac,
            $iterations,
            <$digest as hmac::digest::OutputSizeUser>::output_size(),
        )?;
        let mut mac = hmac::Hmac::<$digest>::new_from_slice(&key).map_err(|_| Error::InvalidLength)?;
        mac.update($data);
        (salt.to_vec(), mac.finalize().into_bytes().to_vec())
    }};
}

pub(crate) fn verify_mac(
    mac_data: &MacData,
    password: Password<'_>,
    data: &[u8],
    budget: &mut KdfBudget,
) -> Result<()> {
    if mac_data.mac.algorithm.oid == oid::PBMAC1_OID {
        return verify_pbmac1(mac_data, password, data, budget);
    }
    if mac_data.iterations > MAX_MAC_ITERATIONS {
        return Err(Error::InvalidParameters);
    }
    budget.charge_mac(mac_data.iterations)?;

    match mac_data.mac.algorithm.oid {
        oid::SHA1_OID => verify_traditional_mac!(Sha1, mac_data, password, data),
        oid::SHA224_OID => verify_traditional_mac!(Sha224, mac_data, password, data),
        oid::SHA256_OID => verify_traditional_mac!(Sha256, mac_data, password, data),
        oid::SHA384_OID => verify_traditional_mac!(Sha384, mac_data, password, data),
        oid::SHA512_OID => verify_traditional_mac!(Sha512, mac_data, password, data),
        oid::SHA512_224_OID => verify_traditional_mac!(Sha512_224, mac_data, password, data),
        oid::SHA512_256_OID => verify_traditional_mac!(Sha512_256, mac_data, password, data),
        _ => Err(Error::UnsupportedEncryptionScheme),
    }
}

/// Verify a PBMAC1 MAC (RFC 9879). The salt and the iteration count are those in
/// the PBMAC1 parameters; the ones in `MacData` have to be ignored.
fn verify_pbmac1(mac_data: &MacData, password: Password<'_>, data: &[u8], budget: &mut KdfBudget) -> Result<()> {
    let params = mac_data.mac.algorithm.parameters.as_ref();
    let params = Pbmac1Params::from_der(&params.ok_or(Error::InvalidParameters)?.to_der()?)?;

    let pbes2::Kdf::Pbkdf2(kdf) = &params.key_derivation_func else {
        return Err(Error::UnsupportedMacAlgorithm);
    };
    if kdf.iteration_count == 0 || kdf.iteration_count > MAX_MAC_ITERATIONS as u32 {
        return Err(Error::InvalidParameters);
    }
    // Files without a key length must be rejected.
    let key_len = match kdf.key_length {
        Some(len) if len >= MIN_PBMAC1_KEY_LEN => usize::from(len),
        _ => return Err(Error::InvalidParameters),
    };
    budget.charge_pbkdf2(kdf, key_len)?;

    let mut key = vec![0; key_len];
    let (password, salt, rounds) = (password.as_utf8(), kdf.salt.as_ref(), kdf.iteration_count);
    match kdf.prf {
        pbes2::Pbkdf2Prf::HmacWithSha224 => pbkdf2_hmac::<Sha224>(password, salt, rounds, &mut key),
        pbes2::Pbkdf2Prf::HmacWithSha256 => pbkdf2_hmac::<Sha256>(password, salt, rounds, &mut key),
        pbes2::Pbkdf2Prf::HmacWithSha384 => pbkdf2_hmac::<Sha384>(password, salt, rounds, &mut key),
        pbes2::Pbkdf2Prf::HmacWithSha512 => pbkdf2_hmac::<Sha512>(password, salt, rounds, &mut key),
        _ => return Err(Error::UnsupportedMacAlgorithm),
    }

    let digest = mac_data.mac.digest.as_bytes();
    match params.message_auth_scheme.oid {
        oid::HMAC_SHA224_KEY_OID => verify_hmac::<hmac::Hmac<Sha224>>(&key, data, digest),
        oid::HMAC_SHA256_KEY_OID => verify_hmac::<hmac::Hmac<Sha256>>(&key, data, digest),
        oid::HMAC_SHA384_KEY_OID => verify_hmac::<hmac::Hmac<Sha384>>(&key, data, digest),
        oid::HMAC_SHA512_KEY_OID => verify_hmac::<hmac::Hmac<Sha512>>(&key, data, digest),
        oid::HMAC_SHA512_224_KEY_OID => verify_hmac::<hmac::Hmac<Sha512_224>>(&key, data, digest),
        oid::HMAC_SHA512_256_KEY_OID => verify_hmac::<hmac::Hmac<Sha512_256>>(&key, data, digest),
        _ => Err(Error::UnsupportedMacAlgorithm),
    }
}

fn verify_hmac<M: Mac + KeyInit>(key: &[u8], data: &[u8], digest: &[u8]) -> Result<()> {
    let mut mac = <M as KeyInit>::new_from_slice(key).map_err(|_| Error::InvalidLength)?;
    mac.update(data);
    Ok(mac.verify_slice(digest)?)
}

pub(crate) fn parse_auth_safe(
    safe: &ContentInfo,
    password: Password<'_>,
    budget: &mut KdfBudget,
) -> Result<ParsedAuthSafe> {
    let data = match safe.content_type {
        oid::CONTENT_TYPE_DATA_OID => OctetString::from_der(&safe.content.to_der()?)?.as_bytes().to_vec(),
        oid::CONTENT_TYPE_ENCRYPTED_DATA_OID => {
            let enc_data = EncryptedData::from_der(&safe.content.to_der()?)?;
            if enc_data.version != CmsVersion::V0 {
                return Err(Error::InvalidVersion);
            }
            if let Some(data) = enc_data
                .enc_content_info
                .encrypted_content
                .as_ref()
                .map(|os| os.as_bytes())
            {
                decrypt(&enc_data.enc_content_info.content_enc_alg, data, password, budget)?
            } else {
                Vec::new()
            }
        }
        _ => {
            return Err(Error::UnsupportedContentType);
        }
    };

    parse_bags(SafeContents::from_der(&data)?, password, budget)
}

fn decrypt(
    alg: &AlgorithmIdentifierOwned,
    data: &[u8],
    password: Password<'_>,
    budget: &mut KdfBudget,
) -> Result<Vec<u8>> {
    match alg.oid {
        oid::PBES2_OID => {
            let params = alg.parameters.as_ref().ok_or(Error::InvalidParameters)?.to_der()?;

            let params = pbes2::Parameters::from_der(&params)?;

            match &params.kdf {
                pbes2::Kdf::Pbkdf2(pbkdf2) if pbkdf2.iteration_count > MAX_KDF_ITERATIONS as u32 => {
                    return Err(Error::InvalidParameters);
                }
                pbes2::Kdf::Scrypt(scrypt) if !scrypt_within_limits(scrypt) => {
                    return Err(Error::InvalidParameters);
                }
                _ => {}
            }
            budget.charge_pbes2(&params)?;

            Ok(params
                .decrypt(password.as_utf8(), data)
                .map_err(|e| Error::Pkcs5Error(format!("{e}")))?)
        }
        #[cfg(feature = "pbes1")]
        oid::PBE_WITH_SHA_AND_40BIT_RC2_CBC_OID | oid::PBE_WITH_SHA_AND3_KEY_TRIPLE_DES_CBC_OID => {
            let params = alg.parameters.as_ref().ok_or(Error::InvalidParameters)?.to_der()?;

            let mut reader = SliceReader::new(&params)?;
            let (salt, iterations) = reader.sequence(|reader| {
                let salt = OctetString::decode(reader)?.as_bytes().to_vec();
                let iterations: i32 = reader.decode()?;
                Ok::<_, Error>((salt, iterations))
            })?;

            if iterations > MAX_KDF_ITERATIONS {
                return Err(Error::InvalidParameters);
            }

            // SHA-1 outputs needed: two for a Triple DES key, one for an RC2 key, and one for the IV.
            let passes = if alg.oid == oid::PBE_WITH_SHA_AND3_KEY_TRIPLE_DES_CBC_OID {
                3
            } else {
                2
            };
            budget.charge_pbes1(iterations, passes)?;

            Pbes1::new(alg.oid, &salt, iterations, PbeMode::Decrypt).encrypt_decrypt(data, password)
        }
        _ => Err(Error::UnsupportedEncryptionScheme),
    }
}

fn encrypt(
    alg: EncryptionAlgorithm,
    iterations: i32,
    data: &[u8],
    password: &str,
) -> Result<(AlgorithmIdentifierOwned, Vec<u8>)> {
    match alg {
        EncryptionAlgorithm::PbeWithHmacSha256AndAes256 => {
            let salt: [u8; 32] = random();
            let iv: [u8; 16] = random();
            let params = pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(iterations as _, &salt, iv)
                .map_err(|e| Error::Pkcs5Error(e.to_string()))?;

            let encrypted = params
                .encrypt(password.as_bytes(), data)
                .map_err(|e| Error::Pkcs5Error(format!("{e}")))?;

            let alg_id = AlgorithmIdentifierOwned {
                oid: alg.to_oid(),
                parameters: Some(Any::from_der(&params.to_der()?)?),
            };

            Ok((alg_id, encrypted))
        }
        #[cfg(feature = "pbes1")]
        EncryptionAlgorithm::PbeWithShaAnd40BitRc4Cbc | EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc => {
            let salt: [u8; 20] = random();
            let encrypted =
                Pbes1::new(alg.to_oid(), &salt, iterations, PbeMode::Encrypt).encrypt_decrypt(data, password.into())?;

            let mut buf = vec![0u8; 64];
            let mut writer = SliceWriter::new(&mut buf);
            let salt = OctetStringRef::new(&salt)?;

            writer.sequence((salt.encoded_len()? + iterations.encoded_len()?)?, |writer| {
                salt.encode(writer)?;
                iterations.encode(writer)?;
                Ok(())
            })?;
            let params = writer.finish()?;

            let alg_id = AlgorithmIdentifierOwned {
                oid: alg.to_oid(),
                parameters: Some(Any::from_der(params)?),
            };
            Ok((alg_id, encrypted))
        }
        #[cfg(not(feature = "pbes1"))]
        _ => Err(Error::UnsupportedEncryptionScheme),
    }
}

fn get_bag_attribute(oid: &ObjectIdentifier, bag: &SafeBag) -> Option<Vec<u8>> {
    if let Some(ref attrs) = bag.bag_attributes {
        attrs.iter().find_map(|a| {
            if a.oid == *oid {
                a.values.iter().next().and_then(|a| a.to_der().ok())
            } else {
                None
            }
        })
    } else {
        None
    }
}

fn parse_bags(bags: SafeContents, password: Password<'_>, budget: &mut KdfBudget) -> Result<ParsedAuthSafe> {
    let mut keys = Vec::new();
    let mut certs = Vec::new();
    let mut secrets = Vec::new();

    for bag in bags {
        let local_key_id = get_bag_attribute(&oid::LOCAL_KEY_ID_OID, &bag)
            .and_then(|a| OctetString::from_der(&a).ok().map(|a| a.as_bytes().to_vec()));

        let friendly_name = get_bag_attribute(&oid::FRIENDLY_NAME_OID, &bag)
            .and_then(|n| BmpString::from_der(&n).ok().map(|a| a.to_string()));

        let trusted = get_bag_attribute(&oid::ORACLE_TRUSTED_KEY_USAGE_OID, &bag)
            .and_then(|n| ObjectIdentifier::from_der(&n).ok())
            .map(|o| o == oid::ANY_EXTENDED_USAGE_OID)
            .unwrap_or_default();

        match bag.bag_id {
            oid::PKCS_12_KEY_BAG_OID => {
                let cs: ContextSpecific<PrivateKeyInfo> = ContextSpecific::from_der(&bag.bag_value)?;
                let key = PrivateKey::from_der(&cs.value.to_der()?)?;
                keys.push(ParsedKeyChain {
                    friendly_name,
                    key,
                    local_key_id: local_key_id.map(Into::into),
                });
            }
            oid::PKCS_12_CERT_BAG_OID => {
                let cs: ContextSpecific<CertBag> = ContextSpecific::from_der(&bag.bag_value)?;
                if cs.value.cert_id != oid::CERT_TYPE_X509_CERTIFICATE_OID {
                    return Err(Error::UnsupportedCertificateType);
                }
                let cert = Certificate::from_der(cs.value.cert_value.as_bytes())?;
                certs.push(ParsedCertificate {
                    friendly_name,
                    local_key_id,
                    trusted,
                    cert,
                });
            }
            oid::PKCS_12_PKCS8_SHROUDED_KEY_BAG_OID => {
                let cs: ContextSpecific<EncryptedPrivateKeyInfo> = ContextSpecific::from_der(&bag.bag_value)?;

                let decrypted = decrypt(
                    &cs.value.encryption_algorithm,
                    cs.value.encrypted_data.as_bytes(),
                    password,
                    budget,
                )?;

                keys.push(ParsedKeyChain {
                    friendly_name,
                    key: PrivateKey::from_der(&decrypted)?,
                    local_key_id: local_key_id.map(Into::into),
                });
            }
            oid::PKCS_12_SECRET_BAG_OID => {
                let secret_bag = SecretBag::from_bag_der(&bag.bag_value)?;

                let priv_key = secret_bag.private_key_info(password, budget);
                // A bag that cannot be decrypted is skipped, but exceeding the limits
                // must not look like a complete import.
                if budget.exceeded() {
                    return Err(Error::InvalidParameters);
                }
                if let Ok(priv_key) = priv_key {
                    let local_key_id = local_key_id
                        .map(LocalKeyId::from)
                        .unwrap_or_else(|| LocalKeyId::from(SECRET_BAG_WITHOUT_LOCAL_KEY_ID));
                    let key = Secret {
                        key_type: SecretKeyType::from_oid(&priv_key.algorithm.oid),
                        key: priv_key.private_key.into_bytes().into(),
                        local_key_id,
                    };
                    secrets.push(ParsedSecret { friendly_name, key });
                }
            }
            _ => {}
        }
    }

    Ok(ParsedAuthSafe { keys, certs, secrets })
}

pub fn certificate_to_safe_bag(
    certificate: &Certificate,
    friendly_name: Option<&str>,
    local_key_id: Option<&[u8]>,
    trusted: bool,
) -> Result<SafeBag> {
    let mut bag_attributes = Attributes::new();

    if let Some(friendly_name) = friendly_name {
        let friendly_name =
            SetOfVec::<AttributeValue>::from_iter([Any::from_der(&BmpString::from_utf8(friendly_name)?.to_der()?)?])?;
        bag_attributes.insert(Attribute {
            oid: oid::FRIENDLY_NAME_OID,
            values: friendly_name,
        })?;
    }

    if let Some(local_key_id) = local_key_id {
        let local_key_id =
            SetOfVec::<AttributeValue>::from_iter([Any::from_der(&OctetStringRef::new(local_key_id)?.to_der()?)?])?;

        bag_attributes.insert(Attribute {
            oid: oid::LOCAL_KEY_ID_OID,
            values: local_key_id,
        })?;
    }

    if trusted {
        let key_usage =
            SetOfVec::<AttributeValue>::from_iter([Any::from_der(&oid::ANY_EXTENDED_USAGE_OID.to_der()?)?])?;

        bag_attributes.insert(Attribute {
            oid: oid::ORACLE_TRUSTED_KEY_USAGE_OID,
            values: key_usage,
        })?;
    }

    let cert_bag = CertBag {
        cert_id: oid::CERT_TYPE_X509_CERTIFICATE_OID,
        cert_value: OctetString::new(certificate.data.clone())?,
    };
    Ok(SafeBag {
        bag_id: oid::PKCS_12_CERT_BAG_OID,
        bag_value: cert_bag.to_der()?,
        bag_attributes: Some(bag_attributes),
    })
}

#[derive(Debug, PartialEq, Eq, Clone, Sequence)]
pub struct SecretBag {
    pub object_identifier: ObjectIdentifier,
    #[asn1(context_specific = "0")]
    pub encrypted_private_key_info: OctetString,
    pub bag_attributes: Option<Attributes>,
}

impl SecretBag {
    pub(crate) fn private_key_info(&self, password: Password<'_>, budget: &mut KdfBudget) -> Result<PrivateKeyInfo> {
        if let Ok(enc_key) =
            pkcs12::pbe_params::EncryptedPrivateKeyInfo::from_der(self.encrypted_private_key_info.as_bytes())
        {
            if let Ok(plain) = decrypt(
                &enc_key.encryption_algorithm,
                enc_key.encrypted_data.as_bytes(),
                password,
                budget,
            ) {
                if let Ok(priv_key) = PrivateKeyInfo::from_der(&plain) {
                    return Ok(priv_key);
                }
            }
        }
        Err(Error::UnsupportedEncryptionScheme)
    }

    pub fn from_bag_der(data: &[u8]) -> Result<SecretBag> {
        let envelope = Any::from_der(data)?;
        Ok(SecretBag::from_der(envelope.value())?)
    }
}

pub fn secret_to_safe_bag(
    key: &Secret,
    algorithm: EncryptionAlgorithm,
    friendly_name: &str,
    iterations: i32,
    password: &str,
) -> Result<SafeBag> {
    let mut bag_attributes = Attributes::new();
    let friendly_name =
        SetOfVec::<AttributeValue>::from_iter([Any::from_der(&BmpString::from_utf8(friendly_name)?.to_der()?)?])?;

    bag_attributes.insert(Attribute {
        oid: oid::FRIENDLY_NAME_OID,
        values: friendly_name,
    })?;

    let local_key_id = SetOfVec::<AttributeValue>::from_iter([Any::from_der(
        &OctetStringRef::new(key.local_key_id.as_ref())?.to_der()?,
    )?])?;

    bag_attributes.insert(Attribute {
        oid: oid::LOCAL_KEY_ID_OID,
        values: local_key_id,
    })?;

    let key_algorithm_identifier = AlgorithmIdentifierOwned {
        oid: key.key_type.to_oid(),
        parameters: None,
    };

    let key_info = PrivateKeyInfo {
        version: Pkcs8Version::V0,
        algorithm: key_algorithm_identifier,
        private_key: OctetString::new(&*key.key)?,
        attributes: None,
    };

    let key_info_der = key_info.to_der()?;

    let (alg_id, encrypted) = encrypt(algorithm, iterations, &key_info_der, password)?;

    let encrypted_key_info = EncryptedPrivateKeyInfo {
        encryption_algorithm: alg_id,
        encrypted_data: OctetString::new(encrypted)?,
    };

    let encrypted_key_info_os = OctetString::new(encrypted_key_info.to_der()?)?;

    let secret_bag = SecretBag {
        object_identifier: oid::PKCS_12_PKCS8_SHROUDED_KEY_BAG_OID,
        encrypted_private_key_info: encrypted_key_info_os,
        bag_attributes: None,
    };

    let any = Any::from_der(&secret_bag.to_der()?)?;

    Ok(SafeBag {
        bag_id: oid::PKCS_12_SECRET_BAG_OID,
        bag_value: any.to_der()?,
        bag_attributes: Some(bag_attributes),
    })
}

pub fn private_key_to_safe_bag(
    key: &PrivateKeyChain,
    friendly_name: &str,
    algorithm: EncryptionAlgorithm,
    iterations: i32,
    password: &str,
) -> Result<SafeBag> {
    let mut bag_attributes = Attributes::new();

    let friendly_name =
        SetOfVec::<AttributeValue>::from_iter([Any::from_der(&BmpString::from_utf8(friendly_name)?.to_der()?)?])?;

    bag_attributes.insert(Attribute {
        oid: oid::FRIENDLY_NAME_OID,
        values: friendly_name,
    })?;

    let local_key_id = SetOfVec::<AttributeValue>::from_iter([Any::from_der(
        &OctetStringRef::new(key.local_key_id.as_ref())?.to_der()?,
    )?])?;

    bag_attributes.insert(Attribute {
        oid: oid::LOCAL_KEY_ID_OID,
        values: local_key_id,
    })?;

    let (alg_id, encrypted) = encrypt(algorithm, iterations, key.key().as_der(), password)?;

    let pk_info = EncryptedPrivateKeyInfo {
        encryption_algorithm: alg_id,
        encrypted_data: OctetString::new(encrypted)?,
    }
    .to_der()?;

    Ok(SafeBag {
        bag_id: oid::PKCS_12_PKCS8_SHROUDED_KEY_BAG_OID,
        bag_value: pk_info,
        bag_attributes: Some(bag_attributes),
    })
}

pub fn cert_bags_to_auth_safe(
    bags: Vec<SafeBag>,
    algorithm: EncryptionAlgorithm,
    iterations: i32,
    password: &str,
) -> Result<ContentInfo> {
    let data = bags.to_der()?;
    let (alg_id, encrypted) = encrypt(algorithm, iterations, &data, password)?;

    let encrypted_data = EncryptedData {
        version: CmsVersion::V0,
        enc_content_info: EncryptedContentInfo {
            content_type: oid::CONTENT_TYPE_DATA_OID,
            content_enc_alg: alg_id,
            encrypted_content: Some(OctetString::new(encrypted)?),
        },
        unprotected_attrs: None,
    };

    Ok(ContentInfo {
        content_type: oid::CONTENT_TYPE_ENCRYPTED_DATA_OID,
        content: Any::from_der(&encrypted_data.to_der()?)?,
    })
}

pub fn key_bags_to_auth_safe(bags: Vec<SafeBag>) -> Result<ContentInfo> {
    Ok(ContentInfo {
        content_type: oid::CONTENT_TYPE_DATA_OID,
        content: Any::from_der(&OctetString::new(bags.to_der()?)?.to_der()?)?,
    })
}

pub fn compute_mac(data: &[u8], algorithm: MacAlgorithm, iterations: i32, password: &str) -> Result<MacData> {
    let (oid, salt, digest) = match algorithm {
        MacAlgorithm::HmacSha1 => {
            let (salt, digest) = compute_traditional_mac!(Sha1, data, iterations, password);
            (oid::SHA1_OID, salt, digest)
        }
        MacAlgorithm::HmacSha224 => {
            let (salt, digest) = compute_traditional_mac!(Sha224, data, iterations, password);
            (oid::SHA224_OID, salt, digest)
        }
        MacAlgorithm::HmacSha256 => {
            let (salt, digest) = compute_traditional_mac!(Sha256, data, iterations, password);
            (oid::SHA256_OID, salt, digest)
        }
        MacAlgorithm::HmacSha384 => {
            let (salt, digest) = compute_traditional_mac!(Sha384, data, iterations, password);
            (oid::SHA384_OID, salt, digest)
        }
        MacAlgorithm::HmacSha512 => {
            let (salt, digest) = compute_traditional_mac!(Sha512, data, iterations, password);
            (oid::SHA512_OID, salt, digest)
        }
        MacAlgorithm::HmacSha512_224 => {
            let (salt, digest) = compute_traditional_mac!(Sha512_224, data, iterations, password);
            (oid::SHA512_224_OID, salt, digest)
        }
        MacAlgorithm::HmacSha512_256 => {
            let (salt, digest) = compute_traditional_mac!(Sha512_256, data, iterations, password);
            (oid::SHA512_256_OID, salt, digest)
        }
    };

    Ok(MacData {
        mac: DigestInfo {
            algorithm: AlgorithmIdentifierOwned { oid, parameters: None },
            digest: OctetString::new(digest)?,
        },
        mac_salt: OctetString::new(salt)?,
        iterations: iterations as _,
    })
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use der::{Any, Decode, Encode};
    use pkcs12::safe_bag::SafeBag;

    use crate::{
        EncryptionAlgorithm, MacAlgorithm,
        codec::{AlgorithmIdentifierOwned, MacData, SecretBag, compute_mac, secret_to_safe_bag, verify_mac},
        error::Error,
        limits::{KdfBudget, Pkcs12Limits},
        oid::{self, BLOWFISH_KEY_OID},
        secret::{Secret, SecretKeyType::Aes},
    };

    #[test]
    fn key_bags_without_local_ids_are_retained_before_import_policy() {
        use crate::{KeyStore, Pkcs12ImportPolicy};
        let store = KeyStore::from_pkcs12(
            include_bytes!("../tests/assets/clear_twocert.p12"),
            "",
            Pkcs12ImportPolicy::Strict,
        )
        .unwrap();
        let chain = store.private_key_chain().unwrap().1;
        let mut bag = super::private_key_to_safe_bag(
            chain,
            "identity",
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            100,
            "",
        )
        .unwrap();
        bag.bag_attributes = None;
        let bag = SafeBag::from_der(&bag.to_der().unwrap()).unwrap();
        let parsed = super::parse_bags(vec![bag], "".into(), &mut budget()).unwrap();
        assert_eq!(parsed.keys.len(), 1);
        assert!(parsed.keys[0].local_key_id.is_none());
        assert_eq!(parsed.keys[0].key.as_der(), chain.key().as_der());
    }

    // Testdata for writing the full SecretBag struct
    const SECRET_BAG_DATA: &str = "oIGzMIGwBgsqhkiG9w0BDAoBAqCBoASBnTCBmjBmBgkqhkiG9w0BBQ0wWTA4BgkqhkiG9w0BBQwwKwQUnuKEvUWqBU1bJE7g5hYeIU3zsmYCAicQAgEgMAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBBEitwx8ZcwYypT521bjuv8BDAARNFyg3PJsKUGvngARYN+vtsXHVXEXLOlghj4awwBVf2BW1hZx5Zow+7CF6b/YE4=";
    const TEST_STORE_PASSWORD: &str = "changeit";

    fn budget() -> KdfBudget {
        KdfBudget::new(&Pkcs12Limits::default())
    }

    #[test]
    fn test_deserialize_bag() {
        let der = STANDARD.decode(SECRET_BAG_DATA).unwrap();
        let top = Any::from_der(&der).unwrap();

        let inner = top.value();

        match SecretBag::from_der(inner) {
            Err(e) => panic!("{}", e),
            Ok(bag) => {
                let inner = bag.encrypted_private_key_info.as_bytes();
                assert_eq!(inner.len(), 157);

                let priv_key = bag.private_key_info(TEST_STORE_PASSWORD.into(), &mut budget()).unwrap();
                assert_eq!(BLOWFISH_KEY_OID, priv_key.algorithm.oid);
            }
        };
    }

    #[test]
    fn test_from_secret_bag() {
        let key = [179, 90, 152, 194, 13, 90, 101, 100, 154, 17, 70, 109, 1, 234, 8, 16];
        let der = STANDARD.decode(SECRET_BAG_DATA).unwrap();
        let secret = SecretBag::from_bag_der(der.as_slice());
        assert!(secret.is_ok());
        if let Ok(secret) = secret {
            let private_key_info = secret.private_key_info(TEST_STORE_PASSWORD.into(), &mut budget());
            match private_key_info {
                Ok(priv_key_info) => {
                    assert_eq!(BLOWFISH_KEY_OID, priv_key_info.algorithm.oid);
                    assert_eq!(key, priv_key_info.private_key.as_bytes());
                }
                Err(e) => {
                    panic!("PrivateKey not readable: {e:}");
                }
            }
        }
    }

    #[test]
    fn test_secret_to_safe_bag() {
        let secret = Secret::builder(Aes).with_length(32).build().unwrap();
        let bag = secret_to_safe_bag(
            &secret,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            "myKey",
            10000,
            TEST_STORE_PASSWORD,
        )
        .unwrap();

        let der = bag.to_der().unwrap();

        let safe_bag = SafeBag::from_der(&der).unwrap();
        let bag = SecretBag::from_bag_der(&safe_bag.bag_value).unwrap();

        let private_key_info = bag.private_key_info(TEST_STORE_PASSWORD.into(), &mut budget()).unwrap();

        let private_key_value = private_key_info.private_key.as_bytes();
        assert_eq!(secret.key(), private_key_value);
        assert_eq!(secret.key().len(), private_key_value.len());
    }

    #[test]
    fn secret_bag_without_local_key_id_is_kept() {
        use cms::cert::x509::attr::{Attribute, AttributeValue, Attributes};
        let secret = Secret::builder(Aes).with_length(32).build().unwrap();
        let bag = secret_to_safe_bag(
            &secret,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            "myKey",
            1000,
            TEST_STORE_PASSWORD,
        )
        .unwrap();

        let mut friendly_only = der::asn1::SetOfVec::<AttributeValue>::new();
        friendly_only
            .insert(Any::from_der(&der::asn1::BmpString::from_utf8("myKey").unwrap().to_der().unwrap()).unwrap())
            .unwrap();
        let mut attrs = Attributes::new();
        attrs
            .insert(Attribute {
                oid: crate::oid::FRIENDLY_NAME_OID,
                values: friendly_only,
            })
            .unwrap();
        let stripped = SafeBag {
            bag_id: bag.bag_id,
            bag_value: bag.bag_value.clone(),
            bag_attributes: Some(attrs),
        };

        let stripped = SafeBag::from_der(&stripped.to_der().unwrap()).unwrap();
        let with_id = SafeBag::from_der(&bag.to_der().unwrap()).unwrap();
        let parsed = super::parse_bags(vec![stripped], TEST_STORE_PASSWORD.into(), &mut budget()).unwrap();
        assert_eq!(
            parsed.secrets.len(),
            1,
            "a secret bag without a local key id must be kept"
        );
        assert_eq!(parsed.secrets[0].friendly_name.as_deref(), Some("myKey"));
        assert_eq!(parsed.secrets[0].key.local_key_id.as_ref(), b"00");
        assert_eq!(parsed.secrets[0].key.key(), secret.key());
        assert_eq!(
            super::parse_bags(vec![with_id], TEST_STORE_PASSWORD.into(), &mut budget())
                .unwrap()
                .secrets
                .len(),
            1
        );
    }

    fn stripped_secret_bag(secret: &Secret, friendly: &str) -> SafeBag {
        use cms::cert::x509::attr::{Attribute, AttributeValue, Attributes};
        let bag = secret_to_safe_bag(
            secret,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            friendly,
            1000,
            TEST_STORE_PASSWORD,
        )
        .unwrap();

        let mut friendly_only = der::asn1::SetOfVec::<AttributeValue>::new();
        friendly_only
            .insert(Any::from_der(&der::asn1::BmpString::from_utf8(friendly).unwrap().to_der().unwrap()).unwrap())
            .unwrap();
        let mut attrs = Attributes::new();
        attrs
            .insert(Attribute {
                oid: crate::oid::FRIENDLY_NAME_OID,
                values: friendly_only,
            })
            .unwrap();

        SafeBag {
            bag_id: bag.bag_id,
            bag_value: bag.bag_value,
            bag_attributes: Some(attrs),
        }
    }

    #[test]
    fn two_secret_bags_without_local_key_id_are_both_kept() {
        let first = Secret::builder(Aes).with_length(32).build().unwrap();
        let second = Secret::builder(Aes).with_length(16).build().unwrap();
        assert_ne!(first.key(), second.key());

        let bags = vec![
            SafeBag::from_der(&stripped_secret_bag(&first, "first").to_der().unwrap()).unwrap(),
            SafeBag::from_der(&stripped_secret_bag(&second, "second").to_der().unwrap()).unwrap(),
        ];
        let parsed = super::parse_bags(bags, TEST_STORE_PASSWORD.into(), &mut budget()).unwrap();

        assert_eq!(parsed.secrets.len(), 2, "both keyless bags must be kept");
        assert_eq!(parsed.secrets[0].key.key(), first.key());
        assert_eq!(parsed.secrets[1].key.key(), second.key());
        for secret in &parsed.secrets {
            assert_eq!(secret.key.local_key_id.as_ref(), b"00");
        }
    }

    #[test]
    fn secret_bag_without_any_bag_attributes_is_kept() {
        let secret = Secret::builder(Aes).with_length(32).build().unwrap();
        let with_name = stripped_secret_bag(&secret, "unnamed");
        let bare = SafeBag {
            bag_id: with_name.bag_id,
            bag_value: with_name.bag_value,
            bag_attributes: None,
        };
        let bare = SafeBag::from_der(&bare.to_der().unwrap()).unwrap();

        let parsed = super::parse_bags(vec![bare], TEST_STORE_PASSWORD.into(), &mut budget()).unwrap();

        assert_eq!(parsed.secrets.len(), 1, "a bag with no attributes must be kept");
        assert_eq!(parsed.secrets[0].friendly_name, None);
        assert_eq!(parsed.secrets[0].key.local_key_id.as_ref(), b"00");
        assert_eq!(parsed.secrets[0].key.key(), secret.key());
    }

    #[test]
    fn a_real_local_key_id_of_00_collides_with_the_marker() {
        let marker = Secret::builder(Aes).with_length(32).build().unwrap();
        let real = Secret::builder(Aes).with_length(16).build().unwrap();
        let real = Secret {
            key_type: real.key_type,
            key: real.key().to_vec(),
            local_key_id: crate::keychain::LocalKeyId(b"00".to_vec()),
        };

        let bags = vec![
            SafeBag::from_der(&stripped_secret_bag(&marker, "marker").to_der().unwrap()).unwrap(),
            SafeBag::from_der(
                &secret_to_safe_bag(
                    &real,
                    EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
                    "real",
                    1000,
                    TEST_STORE_PASSWORD,
                )
                .unwrap()
                .to_der()
                .unwrap(),
            )
            .unwrap(),
        ];
        let parsed = super::parse_bags(bags, TEST_STORE_PASSWORD.into(), &mut budget()).unwrap();

        assert_eq!(parsed.secrets.len(), 2);
        for secret in &parsed.secrets {
            assert_eq!(
                secret.key.local_key_id.as_ref(),
                b"00",
                "a synthesized marker and a real id of the same bytes cannot be told apart"
            );
        }
    }

    #[test]
    fn writing_back_adds_an_explicit_local_key_id() {
        let secret = Secret::builder(Aes).with_length(32).build().unwrap();
        let bag = SafeBag::from_der(&stripped_secret_bag(&secret, "myKey").to_der().unwrap()).unwrap();
        let parsed = super::parse_bags(vec![bag], TEST_STORE_PASSWORD.into(), &mut budget()).unwrap();
        let kept = &parsed.secrets[0];

        let written = secret_to_safe_bag(
            &kept.key,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            kept.friendly_name.as_deref().unwrap_or("myKey"),
            1000,
            TEST_STORE_PASSWORD,
        )
        .unwrap();

        let attrs = written.bag_attributes.as_ref().expect("attributes");
        let mut found: Option<Vec<u8>> = None;
        for attr in attrs.iter() {
            if attr.oid == crate::oid::LOCAL_KEY_ID_OID {
                let value = attr.values.iter().next().expect("one value");
                found = Some(value.to_der().unwrap());
            }
        }
        assert_eq!(
            found.as_deref(),
            Some([0x04, 0x02, 0x30, 0x30].as_slice()),
            "a keyless bag gains an explicit local key id when it is written back, as an OCTET STRING holding 0x30 0x30"
        );

        let reparsed = super::parse_bags(
            vec![SafeBag::from_der(&written.to_der().unwrap()).unwrap()],
            TEST_STORE_PASSWORD.into(),
            &mut budget(),
        )
        .unwrap();
        assert_eq!(reparsed.secrets[0].key.local_key_id.as_ref(), b"00");
    }

    #[test]
    fn traditional_mac_round_trip_sha2_variants() {
        let data = b"authenticated safe";
        let password = TEST_STORE_PASSWORD;
        for algorithm in [
            MacAlgorithm::HmacSha1,
            MacAlgorithm::HmacSha224,
            MacAlgorithm::HmacSha256,
            MacAlgorithm::HmacSha384,
            MacAlgorithm::HmacSha512,
            MacAlgorithm::HmacSha512_224,
            MacAlgorithm::HmacSha512_256,
        ] {
            let mac = compute_mac(data, algorithm, 2048, password).expect("compute MAC");
            verify_mac(&mac, password.into(), data, &mut budget()).expect("verify MAC");
        }
    }

    #[test]
    fn verify_mac_rejects_iterations_above_maximum_before_kdf() {
        let data = b"authenticated safe";
        let mut mac = compute_mac(data, MacAlgorithm::HmacSha256, 1, TEST_STORE_PASSWORD).unwrap();
        mac.iterations = super::MAX_MAC_ITERATIONS + 1;

        let result = verify_mac(&mac, TEST_STORE_PASSWORD.into(), data, &mut budget());

        assert!(matches!(result, Err(Error::InvalidParameters)));
    }

    // MAC with PBMAC1 parameters and a digest that never matches.
    fn pbmac1(tamper: impl FnOnce(&mut pkcs5::pbes2::Pbkdf2Params, &mut der::oid::ObjectIdentifier)) -> MacData {
        let mut kdf = pkcs5::pbes2::Pbkdf2Params::hmac_sha256(1000, &[0x5a; 8]).unwrap();
        kdf.key_length = Some(32);
        let mut hmac = oid::HMAC_SHA256_KEY_OID;
        tamper(&mut kdf, &mut hmac);

        let params = super::Pbmac1Params {
            key_derivation_func: kdf.into(),
            message_auth_scheme: AlgorithmIdentifierOwned {
                oid: hmac,
                parameters: None,
            },
        };
        let mut mac = compute_mac(b"", MacAlgorithm::HmacSha256, 1, "").unwrap();
        mac.mac.algorithm = AlgorithmIdentifierOwned {
            oid: oid::PBMAC1_OID,
            parameters: Some(Any::from_der(&params.to_der().unwrap()).unwrap()),
        };
        mac
    }

    fn verify_pbmac1(mac: &MacData) -> Error {
        verify_mac(mac, TEST_STORE_PASSWORD.into(), b"data", &mut budget()).unwrap_err()
    }

    #[test]
    fn pbmac1_rejects_invalid_parameters() {
        assert!(matches!(verify_pbmac1(&pbmac1(|_, _| ())), Error::MacError(_)));

        for key_length in [None, Some(0), Some(19)] {
            let mac = pbmac1(|kdf, _| kdf.key_length = key_length);
            assert!(matches!(verify_pbmac1(&mac), Error::InvalidParameters));
        }
        for iterations in [0, super::MAX_MAC_ITERATIONS as u32 + 1] {
            let mac = pbmac1(|kdf, _| kdf.iteration_count = iterations);
            assert!(matches!(verify_pbmac1(&mac), Error::InvalidParameters));
        }

        let mac = pbmac1(|kdf, _| kdf.prf = pkcs5::pbes2::Pbkdf2Prf::HmacWithSha1);
        assert!(matches!(verify_pbmac1(&mac), Error::UnsupportedMacAlgorithm));
        let mac = pbmac1(|_, hmac| *hmac = oid::HMAC_SHA1_KEY_OID);
        assert!(matches!(verify_pbmac1(&mac), Error::UnsupportedMacAlgorithm));

        let mut mac = pbmac1(|_, _| ());
        mac.mac.algorithm.parameters = None;
        assert!(matches!(verify_pbmac1(&mac), Error::InvalidParameters));
    }

    #[test]
    fn pbmac1_is_charged_by_its_own_parameters() {
        // A 64-byte key takes two SHA-256 outputs.
        let mut mac = pbmac1(|kdf, _| kdf.key_length = Some(64));
        mac.iterations = i32::MAX;
        let verify = |cost| {
            let mut budget = KdfBudget::new(&Pkcs12Limits::default().max_kdf_cost(cost));
            verify_mac(&mac, TEST_STORE_PASSWORD.into(), b"data", &mut budget).unwrap_err()
        };
        assert!(matches!(verify(2000), Error::MacError(_)));
        assert!(matches!(verify(1999), Error::InvalidParameters));
    }

    #[test]
    fn decrypt_rejects_pbes2_pbkdf2_iterations_above_maximum_before_kdf() {
        let salt = [0x5au8; 32];
        let iv = [0xa5u8; 16];
        let mut params = pkcs5::pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(1000, &salt, iv).unwrap();
        match &mut params.kdf {
            pkcs5::pbes2::Kdf::Pbkdf2(pbkdf2) => {
                pbkdf2.iteration_count = super::MAX_KDF_ITERATIONS as u32 + 1;
            }
            _ => unreachable!("builder always produces PBKDF2"),
        }
        let alg_id = super::AlgorithmIdentifierOwned {
            oid: crate::oid::PBES2_OID,
            parameters: Some(Any::from_der(&params.to_der().unwrap()).unwrap()),
        };

        let result = super::decrypt(&alg_id, b"ciphertext", TEST_STORE_PASSWORD.into(), &mut budget());

        assert!(matches!(result, Err(Error::InvalidParameters)));
    }

    // Builds a PBES2/scrypt AlgorithmIdentifier, letting the caller tamper
    // with the decoded scrypt parameters before re-encoding.
    fn scrypt_alg_id(tamper: impl FnOnce(&mut pkcs5::pbes2::ScryptParams)) -> super::AlgorithmIdentifierOwned {
        let salt = [0x5au8; 32];
        let iv = [0xa5u8; 16];
        let scrypt_params = pkcs5::scrypt::Params::new(4, 8, 1).unwrap();
        let mut params = pkcs5::pbes2::Parameters::generate_scrypt_aes256cbc(scrypt_params, &salt, iv).unwrap();
        match &mut params.kdf {
            pkcs5::pbes2::Kdf::Scrypt(scrypt) => tamper(scrypt),
            _ => unreachable!("builder always produces scrypt"),
        }
        super::AlgorithmIdentifierOwned {
            oid: crate::oid::PBES2_OID,
            parameters: Some(Any::from_der(&params.to_der().unwrap()).unwrap()),
        }
    }

    #[test]
    fn decrypt_rejects_pbes2_scrypt_memory_cost_from_large_n_before_kdf() {
        // r = 8 (from the builder), so N alone pushes 128 * N * r past 1 GiB.
        let alg_id = scrypt_alg_id(|scrypt| {
            scrypt.cost_parameter = (super::MAX_SCRYPT_MEMORY_BYTES / (128 * 8)) + 1;
        });

        let result = super::decrypt(&alg_id, b"ciphertext", TEST_STORE_PASSWORD.into(), &mut budget());

        assert!(matches!(result, Err(Error::InvalidParameters)));
    }

    #[test]
    fn decrypt_rejects_pbes2_scrypt_memory_cost_from_large_block_size_before_kdf() {
        // N within any sane bound, but a huge r blows the 128 * N * r budget —
        // the case a cost-parameter-only guard misses.
        let alg_id = scrypt_alg_id(|scrypt| {
            scrypt.cost_parameter = 1 << 14;
            scrypt.block_size = u16::MAX;
        });

        let result = super::decrypt(&alg_id, b"ciphertext", TEST_STORE_PASSWORD.into(), &mut budget());

        assert!(matches!(result, Err(Error::InvalidParameters)));
    }

    #[test]
    fn decrypt_rejects_pbes2_scrypt_excessive_parallelism_before_kdf() {
        let alg_id = scrypt_alg_id(|scrypt| {
            scrypt.parallelization = super::MAX_SCRYPT_PARALLELISM + 1;
        });

        let result = super::decrypt(&alg_id, b"ciphertext", TEST_STORE_PASSWORD.into(), &mut budget());

        assert!(matches!(result, Err(Error::InvalidParameters)));
    }

    #[cfg(feature = "pbes1")]
    #[test]
    fn decrypt_rejects_pbes1_iterations_above_maximum_before_kdf() {
        use der::{SliceWriter, asn1::OctetStringRef};

        let salt = [0x5au8; 20];
        let iterations: i32 = super::MAX_KDF_ITERATIONS + 1;
        let salt_ref = OctetStringRef::new(&salt).unwrap();
        let mut buf = vec![0u8; 64];
        let mut writer = SliceWriter::new(&mut buf);
        writer
            .sequence(
                (salt_ref.encoded_len().unwrap() + iterations.encoded_len().unwrap()).unwrap(),
                |writer| {
                    salt_ref.encode(writer)?;
                    iterations.encode(writer)?;
                    Ok(())
                },
            )
            .unwrap();
        let params = writer.finish().unwrap();
        let alg_id = super::AlgorithmIdentifierOwned {
            oid: crate::oid::PBE_WITH_SHA_AND3_KEY_TRIPLE_DES_CBC_OID,
            parameters: Some(Any::from_der(params).unwrap()),
        };

        let result = super::decrypt(&alg_id, b"ciphertext", TEST_STORE_PASSWORD.into(), &mut budget());

        assert!(matches!(result, Err(Error::InvalidParameters)));
    }
}
