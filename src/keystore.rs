use std::collections::{BTreeMap, btree_map::Iter};

use cms::content_info::ContentInfo;
use der::{Any, Decode, Encode, asn1::OctetString, oid::ObjectIdentifier};
use hex::ToHex;
use pkcs12::pfx::{Pfx, Version};

use crate::{
    Result,
    archive::Pkcs12Archive,
    cert::Certificate,
    codec::{self, secret_to_safe_bag},
    keychain::PrivateKeyChain,
    limits::Pkcs12Limits,
    oid,
    secret::Secret,
};

/// KeyStoreEntry represents one entry in the keystore
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStoreEntry {
    PrivateKeyChain(PrivateKeyChain),
    Certificate(Certificate),
    Secret(Secret),
}

/// Keystore entries iterator
pub struct Entries<'a> {
    iter: Iter<'a, String, KeyStoreEntry>,
    len: usize,
}

impl Entries<'_> {
    /// Returns a total number of entries
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns true if there are no entries
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = (&'a String, &'a KeyStoreEntry);

    fn next(&mut self) -> Option<Self::Item> {
        self.iter.next()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Pkcs12ImportPolicy {
    /// Ignore unmatched private keys and untrusted certificates
    #[default]
    Strict,
    /// Try to import everything, may produce keychains without certificates
    Relaxed,
    /// Bundle mode: no linking, all entries may be independent
    Raw,
}

/// KeyStore holds a dictionary of [KeyStoreEntry] instances indexed by aliases (names)
#[derive(Debug, Clone, Default)]
pub struct KeyStore {
    entries: BTreeMap<String, KeyStoreEntry>,
}

impl KeyStore {
    /// Create new empty keystore
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse keystore from PKCS#12 data.
    ///
    /// Imported alias collisions are retained with `#2`, `#3`, etc. suffixes.
    /// With no friendly name, the alias falls back to the hex of the local key ID.
    /// For a bag that carried no ID, the fallback alias is `3030` (`0x30 0x30`).
    /// Use [`Pkcs12Archive`] to inspect certificate bags before policy-based
    /// linking and filtering, including duplicates and unrelated certificates.
    ///
    /// The default [`Pkcs12Limits`] apply. Use [`Self::from_pkcs12_with_limits`]
    /// to change them.
    pub fn from_pkcs12(data: &[u8], password: &str, policy: Pkcs12ImportPolicy) -> Result<Self> {
        Self::from_pkcs12_with_limits(data, password, policy, &Pkcs12Limits::default())
    }

    /// Parse keystore from PKCS#12 data like [`Self::from_pkcs12`], with the
    /// given limits on the work done.
    pub fn from_pkcs12_with_limits(
        data: &[u8],
        password: &str,
        policy: Pkcs12ImportPolicy,
        limits: &Pkcs12Limits,
    ) -> Result<Self> {
        let Pkcs12Archive {
            keys: parsed_keys,
            certs: parsed_certs,
            secrets: parsed_secrets,
        } = Pkcs12Archive::from_pkcs12_with_limits(data, password, limits)?;
        let mut keystore = Self::new();

        for key in parsed_keys {
            // The keystore model requires a local key ID; the archive API
            // preserves keys without one for callers with their own policy.
            let Some(local_key_id) = key.local_key_id else {
                continue;
            };
            let should_link = policy != Pkcs12ImportPolicy::Raw;
            let cert_entry = if should_link {
                parsed_certs.iter().find(|c| {
                    c.local_key_id
                        .as_ref()
                        .is_some_and(|k| k.as_slice() == local_key_id.as_ref())
                })
            } else {
                None
            };

            if let Some(mut entry) = cert_entry {
                let alias = key
                    .friendly_name
                    .as_deref()
                    .unwrap_or_else(|| entry.cert.subject.as_ref());

                let mut certs = vec![entry.cert.clone()];
                let leaf_cert = &entry.cert;

                loop {
                    let mut issuers = parsed_certs
                        .iter()
                        .filter(|c| c.cert.subject == entry.cert.issuer && !c.trusted);
                    // A renewed CA can be present with several keys under the same name.
                    let Some(issuer) = issuers
                        .clone()
                        .find(|c| entry.cert.has_authority_key_of(&c.cert))
                        .or_else(|| issuers.next())
                    else {
                        break;
                    };
                    // prevent infinite loop in case of cycle certificate chains
                    if certs.contains(&issuer.cert) {
                        break;
                    }
                    // Avoid duplication of self-signed certs.
                    if issuer.cert.subject != leaf_cert.subject {
                        certs.push(issuer.cert.clone());
                    }
                    if issuer.cert.issuer == issuer.cert.subject {
                        break;
                    }
                    entry = issuer;
                }

                let key_chain = PrivateKeyChain {
                    key: key.key,
                    local_key_id,
                    certs,
                };
                keystore.add_imported_entry(alias, KeyStoreEntry::PrivateKeyChain(key_chain));
            } else if policy != Pkcs12ImportPolicy::Strict {
                let alias = key.friendly_name.clone().unwrap_or_else(|| local_key_id.encode_hex());

                let key_chain = PrivateKeyChain {
                    key: key.key,
                    local_key_id,
                    certs: vec![],
                };
                keystore.add_imported_entry(&alias, KeyStoreEntry::PrivateKeyChain(key_chain));
            }
        }

        for cert in parsed_certs {
            let should_import = policy == Pkcs12ImportPolicy::Raw || (cert.local_key_id.is_none() && cert.trusted);

            if should_import {
                let alias: String = cert.friendly_name.clone().unwrap_or_else(|| cert.cert.subject.clone());
                keystore.add_imported_entry(&alias, KeyStoreEntry::Certificate(cert.cert));
            }
        }

        for secret in parsed_secrets {
            let alias = secret
                .friendly_name
                .clone()
                .unwrap_or_else(|| secret.key.local_key_id.encode_hex());
            keystore.add_imported_entry(&alias, KeyStoreEntry::Secret(secret.key));
        }

        Ok(keystore)
    }

    // Import must not overwrite a bag with the same friendly name. Keep the
    // original alias when possible and suffix collisions deterministically.
    fn add_imported_entry(&mut self, alias: &str, entry: KeyStoreEntry) {
        if !self.entries.contains_key(alias) {
            self.add_entry(alias, entry);
            return;
        }
        let mut suffix = 2;
        loop {
            let candidate = format!("{alias}#{suffix}");
            if !self.entries.contains_key(&candidate) {
                self.add_entry(&candidate, entry);
                return;
            }
            suffix += 1;
        }
    }

    /// Create a keystore writer with a given password to use for data encryption
    pub fn writer<'a, 'b>(&'a self, password: &'b str) -> Pkcs12Writer<'a, 'b> {
        // default values are taken from the JVM java.security config file
        Pkcs12Writer {
            keystore: self,
            password,
            encryption_algorithm: EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            encryption_iterations: 10000,
            mac_algorithm: MacAlgorithm::HmacSha256,
            mac_iterations: 10000,
        }
    }

    /// Get entries iterator
    pub fn entries(&self) -> Entries<'_> {
        let iter = self.entries.iter();
        Entries {
            iter,
            len: self.entries.len(),
        }
    }

    /// Get an entry for a given alias
    pub fn entry(&self, alias: &str) -> Option<&KeyStoreEntry> {
        self.entries.get(alias)
    }

    /// Get entries count in the keystore
    pub fn entries_len(&self) -> usize {
        self.entries.len()
    }

    /// Add a new entry to the keystore
    pub fn add_entry(&mut self, alias: &str, entry: KeyStoreEntry) {
        self.entries.insert(alias.to_owned(), entry);
    }

    /// Delete entry from the keystore
    pub fn delete_entry(&mut self, alias: &str) -> Option<KeyStoreEntry> {
        self.entries.remove(alias)
    }

    /// Rename entry in the keystore. If an entry with new alias already exists it will be replaced
    pub fn rename_entry(&mut self, old_alias: &str, new_alias: &str) -> Option<&KeyStoreEntry> {
        if let Some(old) = self.entries.remove(old_alias) {
            self.entries.insert(new_alias.to_owned(), old);
            self.entry(new_alias)
        } else {
            None
        }
    }

    /// Get the first private keychain
    pub fn private_key_chain(&self) -> Option<(&str, &PrivateKeyChain)> {
        self.entries().find_map(|(alias, entry)| match entry {
            KeyStoreEntry::PrivateKeyChain(chain) => Some((alias.as_str(), chain)),
            _ => None,
        })
    }
}

/// Encryption algorithm to use when creating the PKCS#12 file
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EncryptionAlgorithm {
    PbeWithHmacSha256AndAes256,
    PbeWithShaAnd40BitRc4Cbc,
    PbeWithShaAnd3KeyTripleDesCbc,
}

impl EncryptionAlgorithm {
    pub(crate) fn to_oid(self) -> ObjectIdentifier {
        match self {
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256 => oid::PBES2_OID,
            EncryptionAlgorithm::PbeWithShaAnd40BitRc4Cbc => oid::PBE_WITH_SHA_AND_40BIT_RC2_CBC_OID,
            EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc => oid::PBE_WITH_SHA_AND3_KEY_TRIPLE_DES_CBC_OID,
        }
    }
}

/// MAC algorithm to use when creating the PKCS#12 file
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MacAlgorithm {
    HmacSha1,
    HmacSha224,
    HmacSha256,
    HmacSha384,
    HmacSha512,
    HmacSha512_224,
    HmacSha512_256,
}

/// PKCS#12 writer
pub struct Pkcs12Writer<'a, 'b> {
    keystore: &'a KeyStore,
    password: &'b str,
    encryption_algorithm: EncryptionAlgorithm,
    encryption_iterations: u32,
    mac_algorithm: MacAlgorithm,
    mac_iterations: u32,
}

impl Pkcs12Writer<'_, '_> {
    /// Set an encryption algorithm. Default is [EncryptionAlgorithm::PbeWithHmacSha256AndAes256]
    pub fn encryption_algorithm(mut self, algorithm: EncryptionAlgorithm) -> Self {
        self.encryption_algorithm = algorithm;
        self
    }

    /// Set the number of iterations for encryption key derivation. Default is 10,000.
    pub fn encryption_iterations(mut self, iterations: u32) -> Self {
        self.encryption_iterations = iterations;
        self
    }

    /// Set MAC algorithm. Default is [MacAlgorithm::HmacSha256]
    pub fn mac_algorithm(mut self, algorithm: MacAlgorithm) -> Self {
        self.mac_algorithm = algorithm;
        self
    }

    /// Set the number of iterations for MAC key derivation. Default is 10,000.
    pub fn mac_iterations(mut self, iterations: u32) -> Self {
        self.mac_iterations = iterations;
        self
    }

    /// Write keystore into PKCS#12 format
    pub fn write(self) -> Result<Vec<u8>> {
        let mut cert_bags = Vec::new();

        let certs = self.keystore.entries.iter().filter_map(|(alias, entry)| match entry {
            KeyStoreEntry::PrivateKeyChain(_) => None,
            KeyStoreEntry::Certificate(cert) => Some((alias, cert)),
            KeyStoreEntry::Secret(_) => None,
        });

        for (alias, cert) in certs {
            cert_bags.push(codec::certificate_to_safe_bag(cert, Some(alias), None, true)?);
        }

        let chain_certs = self
            .keystore
            .entries
            .values()
            .filter_map(|entry| match entry {
                KeyStoreEntry::PrivateKeyChain(chain) => Some(chain.certs.iter().enumerate().map(|(i, c)| {
                    (
                        if i == 0 {
                            Some(chain.local_key_id.as_ref())
                        } else {
                            None
                        },
                        c,
                    )
                })),
                KeyStoreEntry::Certificate(_) => None,
                KeyStoreEntry::Secret(_) => None,
            })
            .flatten();

        for (local_key_id, cert) in chain_certs {
            // friendlyName is optional BMPString metadata. A certificate subject
            // may contain supplementary Unicode in its UTF8String attributes;
            // omit the generated label rather than rejecting the certificate.
            let friendly_name = cert
                .subject
                .chars()
                .all(|c| u32::from(c) <= 0xffff)
                .then_some(cert.subject.as_str());
            cert_bags.push(codec::certificate_to_safe_bag(
                cert,
                friendly_name,
                local_key_id,
                false,
            )?);
        }

        let certs_safe = codec::cert_bags_to_auth_safe(
            cert_bags,
            self.encryption_algorithm,
            self.encryption_iterations as i32,
            self.password,
        )?;

        let private_keys = self.keystore.entries.iter().filter_map(|(alias, entry)| match entry {
            KeyStoreEntry::PrivateKeyChain(chain) => Some((alias, chain)),
            KeyStoreEntry::Certificate(_) => None,
            KeyStoreEntry::Secret(_) => None,
        });

        let mut key_bags = Vec::new();

        for (alias, chain) in private_keys {
            key_bags.push(codec::private_key_to_safe_bag(
                chain,
                alias,
                self.encryption_algorithm,
                self.encryption_iterations as i32,
                self.password,
            )?);
        }

        let keys_safe = codec::key_bags_to_auth_safe(key_bags)?;

        let mut safes = vec![certs_safe, keys_safe];

        let secrets = self.keystore.entries.iter().filter_map(|(alias, entry)| match entry {
            KeyStoreEntry::PrivateKeyChain(_) => None,
            KeyStoreEntry::Certificate(_) => None,
            KeyStoreEntry::Secret(secret) => Some((alias, secret)),
        });

        for (alias, secret) in secrets {
            let bag = secret_to_safe_bag(
                secret,
                self.encryption_algorithm,
                alias,
                self.encryption_iterations as i32,
                self.password,
            )?;
            safes.push(codec::key_bags_to_auth_safe(vec![bag])?);
        }

        let safe_bags = OctetString::new(safes.to_der()?)?;
        let auth_safe = ContentInfo {
            content_type: oid::CONTENT_TYPE_DATA_OID,
            content: Any::from_der(&safe_bags.to_der()?)?,
        };

        let mac_data = codec::compute_mac(
            auth_safe.content.value(),
            self.mac_algorithm,
            self.mac_iterations as i32,
            self.password,
        )?;

        let pfx = Pfx {
            version: Version::V3,
            auth_safe,
            mac_data: Some(mac_data),
        };

        Ok(pfx.to_der()?)
    }
}

#[cfg(test)]
mod tests {
    use cms::cert::x509::attr::{Attribute, AttributeValue, Attributes};
    use der::asn1::{BmpString, SetOfVec};
    use pkcs12::safe_bag::SafeBag;

    use super::*;
    use crate::{
        EncryptionAlgorithm, MacAlgorithm, Pkcs12ImportPolicy,
        error::Error,
        oid::FRIENDLY_NAME_OID,
        secret::{Secret, SecretKeyType::Aes},
    };

    const PASSWORD: &str = "changeit";

    /// A SecretBag built by the crate's own writer, with its bag attributes
    /// replaced by a friendlyName alone or removed entirely.
    fn secret_bag(secret: &Secret, friendly: Option<&str>) -> SafeBag {
        let bag = codec::secret_to_safe_bag(
            secret,
            EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
            friendly.unwrap_or("unnamed"),
            1000,
            PASSWORD,
        )
        .unwrap();

        let attrs = friendly.map(|name| {
            let mut values = SetOfVec::<AttributeValue>::new();
            values
                .insert(Any::from_der(&BmpString::from_utf8(name).unwrap().to_der().unwrap()).unwrap())
                .unwrap();
            let mut attrs = Attributes::new();
            attrs
                .insert(Attribute {
                    oid: FRIENDLY_NAME_OID,
                    values,
                })
                .unwrap();
            attrs
        });

        // Returned without a DER round trip: `SafeBag` stores the [0] wrapper
        // inside `bag_value` after decoding, so re-encoding a decoded bag
        // nests the wrapper twice. Bags built here go straight into the file.
        SafeBag {
            bag_id: bag.bag_id,
            bag_value: bag.bag_value,
            bag_attributes: attrs,
        }
    }

    /// A whole PKCS#12 file whose authenticated safe holds exactly these bags,
    /// assembled the way `Pkcs12Writer::write` assembles one.
    fn pfx(bags: Vec<SafeBag>) -> Vec<u8> {
        let safes = vec![codec::key_bags_to_auth_safe(bags).unwrap()];
        let safe_bags = OctetString::new(safes.to_der().unwrap()).unwrap();
        let auth_safe = ContentInfo {
            content_type: oid::CONTENT_TYPE_DATA_OID,
            content: Any::from_der(&safe_bags.to_der().unwrap()).unwrap(),
        };
        let mac_data =
            codec::compute_mac(auth_safe.content.value(), MacAlgorithm::HmacSha256, 10000, PASSWORD).unwrap();
        Pfx {
            version: Version::V3,
            auth_safe,
            mac_data: Some(mac_data),
        }
        .to_der()
        .unwrap()
    }

    fn secrets(store: &KeyStore) -> Vec<(String, Secret)> {
        store
            .entries()
            .map(|(alias, entry)| match entry {
                KeyStoreEntry::Secret(secret) => (alias.clone(), secret.clone()),
                other => panic!("unexpected entry {other:?}"),
            })
            .collect()
    }

    #[test]
    fn from_pkcs12_keeps_a_secret_bag_with_only_a_friendly_name() {
        let secret = Secret::builder(Aes).with_length(32).build().unwrap();
        let data = pfx(vec![secret_bag(&secret, Some("myKey"))]);

        let store = KeyStore::from_pkcs12(&data, PASSWORD, Pkcs12ImportPolicy::Strict).unwrap();

        let imported = secrets(&store);
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].0, "myKey");
        assert_eq!(imported[0].1.key(), secret.key());
        assert_eq!(imported[0].1.local_key_id.as_ref(), b"00");
    }

    #[test]
    fn from_pkcs12_keeps_a_secret_bag_with_no_attributes() {
        let secret = Secret::builder(Aes).with_length(32).build().unwrap();
        let data = pfx(vec![secret_bag(&secret, None)]);

        let store = KeyStore::from_pkcs12(&data, PASSWORD, Pkcs12ImportPolicy::Strict).unwrap();

        let imported = secrets(&store);
        assert_eq!(imported.len(), 1);
        // No friendlyName: the alias is the marker id in hex.
        assert_eq!(imported[0].0, "3030");
        assert_eq!(imported[0].1.key(), secret.key());
        assert_eq!(imported[0].1.local_key_id.as_ref(), b"00");
    }

    #[test]
    fn two_secret_bags_without_attributes_are_both_imported() {
        let first = Secret::builder(Aes).with_length(32).build().unwrap();
        let second = Secret::builder(Aes).with_length(16).build().unwrap();
        let data = pfx(vec![secret_bag(&first, None), secret_bag(&second, None)]);

        let store = KeyStore::from_pkcs12(&data, PASSWORD, Pkcs12ImportPolicy::Strict).unwrap();

        let imported = secrets(&store);
        assert_eq!(imported.len(), 2);
        assert_eq!(imported[0].0, "3030");
        assert_eq!(imported[1].0, "3030#2");
        assert_eq!(imported[0].1.key(), first.key());
        assert_eq!(imported[1].1.key(), second.key());
    }

    /// Replace the encryption parameters of a secret bag, leaving a ciphertext
    /// that does not decrypt with them.
    fn with_kdf(bag: SafeBag, kdf: pkcs5::scrypt::Params) -> SafeBag {
        let params = pkcs5::pbes2::Parameters::generate_scrypt_aes256cbc(kdf, &[1; 16], [2; 16]).unwrap();
        let mut secret = codec::SecretBag::from_der(&bag.bag_value).unwrap();
        let mut info =
            pkcs12::pbe_params::EncryptedPrivateKeyInfo::from_der(secret.encrypted_private_key_info.as_bytes())
                .unwrap();
        info.encryption_algorithm.parameters = Some(Any::from_der(&params.to_der().unwrap()).unwrap());
        secret.encrypted_private_key_info = OctetString::new(info.to_der().unwrap()).unwrap();
        SafeBag {
            bag_value: secret.to_der().unwrap(),
            ..bag
        }
    }

    fn import(data: &[u8], limits: Pkcs12Limits) -> Result<KeyStore> {
        KeyStore::from_pkcs12_with_limits(data, PASSWORD, Pkcs12ImportPolicy::Strict, &limits)
    }

    #[test]
    fn kdf_cost_is_limited_for_the_whole_file() {
        let secret = Secret::builder(Aes).with_length(32).build().unwrap();
        let data = pfx(vec![secret_bag(&secret, Some("a")), secret_bag(&secret, Some("b"))]);

        // 10,000 MAC iterations and 1,000 for each bag.
        let store = import(&data, Pkcs12Limits::default().max_kdf_cost(12_000)).unwrap();
        assert_eq!(store.entries_len(), 2);

        // Running out in the last bag is an error, not an incomplete store.
        let result = import(&data, Pkcs12Limits::default().max_kdf_cost(11_999));
        assert!(matches!(result, Err(Error::InvalidParameters)));
    }

    #[test]
    fn default_limits_reject_expensive_scrypt() {
        let secret = Secret::builder(Aes).with_length(32).build().unwrap();
        // Within the limits for one derivation: 1 GiB and p = 16.
        let kdf = pkcs5::scrypt::Params::new(20, 8, 16).unwrap();
        let data = pfx(vec![with_kdf(secret_bag(&secret, None), kdf)]);

        let result = import(&data, Pkcs12Limits::default());
        assert!(matches!(result, Err(Error::InvalidParameters)));
    }

    #[test]
    fn scrypt_can_be_refused() {
        let secret = Secret::builder(Aes).with_length(32).build().unwrap();
        let kdf = pkcs5::scrypt::Params::new(4, 8, 1).unwrap();
        let data = pfx(vec![
            with_kdf(secret_bag(&secret, Some("junk")), kdf),
            secret_bag(&secret, Some("good")),
        ]);

        // Within the limits, a bag that does not decrypt is still skipped.
        let store = import(&data, Pkcs12Limits::default()).unwrap();
        assert_eq!(store.entries_len(), 1);

        let result = import(&data, Pkcs12Limits::default().allow_scrypt(false));
        assert!(matches!(result, Err(Error::InvalidParameters)));
    }
}
