use pkcs5::pbes2;

use crate::{Result, error::Error};

const DEFAULT_MAX_KDF_COST: u64 = 10_000_000;

// Cost of one scrypt N * r * p unit, in PBKDF2 iterations. Measured at about 3.3.
const SCRYPT_COST_FACTOR: u64 = 3;

/// Limits on the work done to decode one PKCS#12 archive.
///
/// The file chooses its key derivation parameters and the number of encrypted
/// parts, so without a limit a small file can take a very long time to decode.
///
/// The key derivation cost is counted for the whole archive, before each
/// derivation, in units of roughly one PBKDF2 iteration:
///
/// * PBKDF2: the iteration count, multiplied by the number of hash outputs needed for the key;
/// * scrypt: `3 * N * r * p`;
/// * PBES1: 1.5 times the iteration count for Triple DES, and the iteration count for RC2;
/// * MAC: the iteration count, and for PBMAC1 the same as PBKDF2.
///
/// When an empty password is tried in both of its encodings, the two attempts
/// share one limit. An archive that exceeds a limit is rejected with
/// [`Error::InvalidParameters`].
///
/// Fixed limits on each derivation apply as well and cannot be raised: 1,000,000
/// iterations, and for scrypt 1 GiB of memory and a parallelism of 16.
///
/// ```rust
/// use p12_keystore::Pkcs12Limits;
///
/// let limits = Pkcs12Limits::default().max_kdf_cost(1_000_000).allow_scrypt(false);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pkcs12Limits {
    max_kdf_cost: u64,
    allow_scrypt: bool,
}

impl Default for Pkcs12Limits {
    fn default() -> Self {
        Self {
            max_kdf_cost: DEFAULT_MAX_KDF_COST,
            allow_scrypt: true,
        }
    }
}

impl Pkcs12Limits {
    /// Set the maximum total key derivation cost of an archive. Default is 10,000,000.
    pub fn max_kdf_cost(mut self, cost: u64) -> Self {
        self.max_kdf_cost = cost;
        self
    }

    /// Set whether archives that use scrypt are accepted. Default is `true`.
    pub fn allow_scrypt(mut self, allow: bool) -> Self {
        self.allow_scrypt = allow;
        self
    }
}

/// Key derivation work left for one archive.
#[derive(Debug)]
pub(crate) struct KdfBudget {
    remaining: u64,
    allow_scrypt: bool,
    exceeded: bool,
}

impl KdfBudget {
    pub(crate) fn new(limits: &Pkcs12Limits) -> Self {
        Self {
            remaining: limits.max_kdf_cost,
            allow_scrypt: limits.allow_scrypt,
            exceeded: false,
        }
    }

    /// Whether a derivation was refused. Decoding must then fail as a whole,
    /// even where other decryption errors are ignored.
    pub(crate) fn exceeded(&self) -> bool {
        self.exceeded
    }

    fn refuse(&mut self) -> Result<()> {
        self.exceeded = true;
        Err(Error::InvalidParameters)
    }

    fn charge(&mut self, cost: u64) -> Result<()> {
        match self.remaining.checked_sub(cost) {
            Some(remaining) if !self.exceeded => {
                self.remaining = remaining;
                Ok(())
            }
            _ => self.refuse(),
        }
    }

    pub(crate) fn charge_mac(&mut self, iterations: i32) -> Result<()> {
        // The KDF itself rejects non-positive counts.
        self.charge(u64::try_from(iterations).unwrap_or(0))
    }

    /// Charge for PBES1, which runs the PKCS#12 KDF for `passes` hash outputs.
    /// One of its iterations is a single hash, about half of an HMAC.
    #[cfg(feature = "pbes1")]
    pub(crate) fn charge_pbes1(&mut self, iterations: i32, passes: u64) -> Result<()> {
        self.charge(
            u64::try_from(iterations)
                .unwrap_or(0)
                .saturating_mul(passes)
                .div_ceil(2),
        )
    }

    pub(crate) fn charge_pbkdf2(&mut self, params: &pbes2::Pbkdf2Params, key_size: usize) -> Result<()> {
        let output_size = match params.prf {
            pbes2::Pbkdf2Prf::HmacWithSha1 => 20,
            pbes2::Pbkdf2Prf::HmacWithSha224 => 28,
            pbes2::Pbkdf2Prf::HmacWithSha256 => 32,
            pbes2::Pbkdf2Prf::HmacWithSha384 => 48,
            pbes2::Pbkdf2Prf::HmacWithSha512 => 64,
            // Assume the smallest output for a PRF added later.
            _ => 20,
        };
        let blocks = key_size.div_ceil(output_size) as u64;
        self.charge(u64::from(params.iteration_count).saturating_mul(blocks))
    }

    pub(crate) fn charge_pbes2(&mut self, params: &pbes2::Parameters) -> Result<()> {
        match &params.kdf {
            pbes2::Kdf::Pbkdf2(pbkdf2) => self.charge_pbkdf2(pbkdf2, params.encryption.key_size()),
            pbes2::Kdf::Scrypt(_) if !self.allow_scrypt => self.refuse(),
            pbes2::Kdf::Scrypt(scrypt) => self.charge(
                scrypt
                    .cost_parameter
                    .saturating_mul(u64::from(scrypt.block_size))
                    .saturating_mul(u64::from(scrypt.parallelization))
                    .saturating_mul(SCRYPT_COST_FACTOR),
            ),
            // `Kdf` is non-exhaustive: refuse what cannot be priced.
            _ => self.refuse(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(cost: u64) -> KdfBudget {
        KdfBudget::new(&Pkcs12Limits::default().max_kdf_cost(cost))
    }

    fn pbkdf2(prf: pbes2::Pbkdf2Prf) -> pbes2::Parameters {
        let mut params = pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(1000, &[1; 16], [2; 16]).unwrap();
        if let pbes2::Kdf::Pbkdf2(pbkdf2) = &mut params.kdf {
            pbkdf2.prf = prf;
        }
        params
    }

    #[test]
    fn budget_is_shared_and_stays_exceeded() {
        let mut budget = budget(1000);
        budget.charge_mac(600).unwrap();
        budget.charge_mac(400).unwrap();
        assert!(!budget.exceeded());
        assert!(matches!(budget.charge_mac(1), Err(Error::InvalidParameters)));
        assert!(budget.exceeded());
        assert!(budget.charge_mac(0).is_err());
    }

    #[test]
    fn pbkdf2_is_charged_per_output_block() {
        let sha256 = pbkdf2(pbes2::Pbkdf2Prf::HmacWithSha256);
        assert!(budget(1000).charge_pbes2(&sha256).is_ok());
        assert!(budget(999).charge_pbes2(&sha256).is_err());

        // A 32-byte key takes two SHA-1 outputs.
        let sha1 = pbkdf2(pbes2::Pbkdf2Prf::HmacWithSha1);
        assert!(budget(2000).charge_pbes2(&sha1).is_ok());
        assert!(budget(1999).charge_pbes2(&sha1).is_err());
    }

    #[test]
    fn scrypt_is_charged_by_all_parameters() {
        let params = pkcs5::scrypt::Params::new(4, 8, 2).unwrap();
        let params = pbes2::Parameters::generate_scrypt_aes256cbc(params, &[1; 16], [2; 16]).unwrap();
        let cost = 3 * 16 * 8 * 2;
        assert!(budget(cost).charge_pbes2(&params).is_ok());
        assert!(budget(cost - 1).charge_pbes2(&params).is_err());
    }

    #[cfg(feature = "pbes1")]
    #[test]
    fn pbes1_is_charged_per_pass() {
        assert!(budget(1500).charge_pbes1(1000, 3).is_ok());
        assert!(budget(1499).charge_pbes1(1000, 3).is_err());
    }
}
