//! Key derivation for containers keyed through Argon2id ("format 3").
//!
//! A container from before this (formats 1 and 2) hands the passphrase to
//! SQLCipher, which runs PBKDF2-HMAC-SHA512 over it. PBKDF2 needs next to
//! no memory, so guessing parallelizes cheaply on graphics cards. A format
//! 3 container runs the passphrase through Argon2id first - memory-hard:
//! every guess needs the full amount of RAM for its whole duration - and
//! hands SQLCipher the resulting 256-bit key as a raw key, which skips
//! PBKDF2 for the encryption key.
//!
//! What tells the two apart has to be readable before anything can be
//! decrypted, and an SQLCipher file has exactly one such place: the 16
//! byte salt it starts with. A format 3 container's salt is therefore
//! chosen by coffer rather than left to SQLCipher:
//!
//! ```text
//! byte  0..4   "COF\x03"                    magic
//! byte  4      log2 of the memory in KiB    18 = 256 MiB
//! byte  5      passes (Argon2's t)
//! byte  6      lanes  (Argon2's p)
//! byte  7..16  nine random bytes
//! ```
//!
//! All 16 bytes are Argon2id's salt, so the parameters are bound into the
//! key: lowering them in the file yields a different key, not a cheaper
//! attack. Nothing else about the file differs - same tables, same page
//! format, same HMACs - and a salt that merely happens to begin with the
//! magic (one in four billion for an older container) is harmless, because
//! opening falls back to PBKDF2 when the Argon2id key does not fit (see
//! `db::unlock` and `db::open_container`).

use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use std::io::Read;
use zeroize::{Zeroize, Zeroizing};

pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

const MAGIC: [u8; 4] = *b"COF\x03";

/// 64 MiB, the least RFC 9106 recommends for memory-constrained systems.
pub const MIN_MEMORY_LOG2: u8 = 16;
/// 2 GiB. Also what a hostile file can make coffer allocate at most.
pub const MAX_MEMORY_LOG2: u8 = 21;
/// 256 MiB: out of reach for cheap mass parallelism, still fine on a
/// Raspberry Pi with 1 GiB.
pub const DEFAULT_MEMORY_LOG2: u8 = 18;
pub const DEFAULT_PASSES: u8 = 3;
const MAX_PASSES: u8 = 16;
const MAX_LANES: u8 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory as a power of two in KiB.
    pub memory_log2: u8,
    pub passes: u8,
    pub lanes: u8,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Argon2Params { memory_log2: DEFAULT_MEMORY_LOG2, passes: DEFAULT_PASSES, lanes: 1 }
    }
}

impl Argon2Params {
    pub fn memory_kib(self) -> u32 {
        1u32 << self.memory_log2
    }

    pub fn memory_bytes(self) -> u64 {
        u64::from(self.memory_kib()) * 1024
    }

    fn is_valid(self) -> bool {
        (MIN_MEMORY_LOG2..=MAX_MEMORY_LOG2).contains(&self.memory_log2)
            && (1..=MAX_PASSES).contains(&self.passes)
            && (1..=MAX_LANES).contains(&self.lanes)
    }

    /// Parameters with `bytes` of memory, which has to be a power of two
    /// within the supported range (the salt stores it as an exponent).
    pub fn with_memory(bytes: u64) -> Result<Argon2Params> {
        let allowed = || {
            (MIN_MEMORY_LOG2..=MAX_MEMORY_LOG2)
                .map(|e| human_memory(1u64 << (e + 10)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !bytes.is_power_of_two() || bytes < 1024 {
            bail!("key derivation memory must be one of {}", allowed());
        }
        let log2 = bytes.trailing_zeros() - 10;
        let params = Argon2Params { memory_log2: log2.min(255) as u8, ..Argon2Params::default() };
        if !params.is_valid() {
            bail!("key derivation memory must be one of {}", allowed());
        }
        Ok(params)
    }

    /// "256 MiB, 3 passes" - for messages and `coffer info`.
    pub fn describe(self) -> String {
        let lanes = if self.lanes == 1 { String::new() } else { format!(", {} lanes", self.lanes) };
        format!(
            "{}, {} pass{}{lanes}",
            human_memory(self.memory_bytes()),
            self.passes,
            if self.passes == 1 { "" } else { "es" }
        )
    }

    /// A fresh salt carrying these parameters (see the module comment).
    pub fn new_salt(self) -> Result<[u8; SALT_LEN]> {
        if !self.is_valid() {
            bail!("unsupported key derivation parameters");
        }
        let mut salt = [0u8; SALT_LEN];
        salt[..4].copy_from_slice(&MAGIC);
        salt[4] = self.memory_log2;
        salt[5] = self.passes;
        salt[6] = self.lanes;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut salt[7..]))
            .context("reading /dev/urandom")?;
        Ok(salt)
    }
}

fn human_memory(bytes: u64) -> String {
    if bytes >= 1 << 30 {
        format!("{} GiB", bytes >> 30)
    } else {
        format!("{} MiB", bytes >> 20)
    }
}

/// What a container's salt says about how it is keyed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaltKind {
    /// No magic: SQLCipher's own random salt, PBKDF2.
    Plain,
    /// Argon2id with these parameters.
    Argon2id(Argon2Params),
    /// The magic, but parameters this version cannot do - a container from
    /// a newer coffer, or (one in four billion) a plain salt by chance.
    Unsupported,
}

pub fn classify(salt: &[u8; SALT_LEN]) -> SaltKind {
    if salt[..4] != MAGIC {
        return SaltKind::Plain;
    }
    let params = Argon2Params { memory_log2: salt[4], passes: salt[5], lanes: salt[6] };
    if params.is_valid() {
        SaltKind::Argon2id(params)
    } else {
        SaltKind::Unsupported
    }
}

/// Argon2id (version 1.3) of `secret` under the whole salt, 32 bytes out.
///
/// The memory is allocated here rather than inside the argon2 crate so
/// that not getting it is an error message instead of an abort - on a
/// small machine, or for a container made with more memory than this one
/// has, that is the difference between "use a machine with more RAM" and
/// a crash.
pub fn derive(secret: &str, salt: &[u8; SALT_LEN], params: Argon2Params) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if !params.is_valid() {
        bail!("unsupported key derivation parameters");
    }
    let argon_params = Params::new(params.memory_kib(), u32::from(params.passes), u32::from(params.lanes), Some(KEY_LEN))
        .map_err(|e| anyhow!("key derivation parameters: {e}"))?;
    let block_count = argon_params.block_count();
    let mut blocks: Vec<Block> = Vec::new();
    blocks.try_reserve_exact(block_count).map_err(|_| {
        anyhow!(
            "not enough memory for this container's key derivation: Argon2id needs {} of RAM",
            human_memory(params.memory_bytes())
        )
    })?;
    blocks.resize(block_count, Block::new());

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params).hash_password_into_with_memory(
        secret.as_bytes(),
        salt,
        &mut *key,
        &mut blocks,
    );
    // The working memory is as good as the key to whoever reads it.
    for block in blocks.iter_mut() {
        block.zeroize();
    }
    result.map_err(|e| anyhow!("key derivation failed: {e}"))?;
    Ok(key)
}

/// The key as SQLCipher takes it in `PRAGMA key` / `PRAGMA rekey`: a blob
/// literal, `x'<64 hex digits>'`, or with a salt `x'<64><32>'`. The form
/// with the salt is what makes a *new* file start with that salt; for an
/// existing file it names the salt the file already has.
pub fn raw_key_literal(key: &[u8; KEY_LEN], salt: Option<&[u8; SALT_LEN]>) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(3 + 2 * (KEY_LEN + SALT_LEN)));
    out.push_str("x'");
    for byte in key.iter().chain(salt.into_iter().flatten()) {
        out.push(char::from_digit(u32::from(byte >> 4), 16).expect("nibble"));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).expect("nibble"));
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn salt_for(params: Argon2Params) -> [u8; SALT_LEN] {
        let mut salt = [0u8; SALT_LEN];
        salt[..4].copy_from_slice(&MAGIC);
        salt[4] = params.memory_log2;
        salt[5] = params.passes;
        salt[6] = params.lanes;
        salt[7..].copy_from_slice(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        salt
    }

    /// Known answers from an independent implementation, so that a
    /// container's key can always be re-derived without coffer:
    ///
    /// ```text
    /// openssl kdf -keylen 32 -kdfopt pass:password \
    ///     -kdfopt hexsalt:434f4603100301000102030405060708 \
    ///     -kdfopt iter:3 -kdfopt memcost:65536 -kdfopt lanes:1 ARGON2ID
    /// ```
    ///
    /// (OpenSSL 3.5; the salt is "COF\x03", 2^16 KiB, 3 passes, 1 lane,
    /// then 00..08.) The second vector has four lanes, which this build
    /// computes one after the other - the result must not depend on that.
    #[test]
    fn argon2id_matches_openssl() {
        let one_lane = Argon2Params { memory_log2: 16, passes: 3, lanes: 1 };
        assert_eq!(hex(&salt_for(one_lane)), "434f4603100301000102030405060708");
        assert_eq!(
            hex(&*derive("password", &salt_for(one_lane), one_lane).unwrap()),
            "0caf744cb578c846751b0f84b260460d2b03e46f0a1ecd3d20ee168cb71f70ce"
        );
        let four_lanes = Argon2Params { memory_log2: 16, passes: 2, lanes: 4 };
        assert_eq!(hex(&salt_for(four_lanes)), "434f4603100204000102030405060708");
        assert_eq!(
            hex(&*derive("correct horse battery staple", &salt_for(four_lanes), four_lanes).unwrap()),
            FOUR_LANES_KEY
        );
    }
    const FOUR_LANES_KEY: &str = "1ca720efe48d02e41818c27ef5c16aa516fa12e6aceae084da30f4bce8b44ac0";

    #[test]
    fn key_depends_on_secret_salt_and_parameters() {
        let p = Argon2Params { memory_log2: 16, passes: 1, lanes: 1 };
        let salt = salt_for(p);
        let base = derive("secret", &salt, p).unwrap();
        assert_eq!(*base, *derive("secret", &salt, p).unwrap());
        assert_ne!(*base, *derive("secret2", &salt, p).unwrap());
        let mut other = salt;
        other[15] ^= 1;
        assert_ne!(*base, *derive("secret", &other, p).unwrap());
        // Same salt bytes, different work: must be a different key too.
        let more = Argon2Params { passes: 2, ..p };
        assert_ne!(*base, *derive("secret", &salt, more).unwrap());
    }

    #[test]
    fn salts_carry_their_parameters() {
        for params in [
            Argon2Params::default(),
            Argon2Params { memory_log2: MIN_MEMORY_LOG2, passes: 1, lanes: 1 },
            Argon2Params { memory_log2: MAX_MEMORY_LOG2, passes: MAX_PASSES, lanes: MAX_LANES },
        ] {
            let salt = params.new_salt().unwrap();
            assert_eq!(classify(&salt), SaltKind::Argon2id(params));
            assert_ne!(salt[7..], params.new_salt().unwrap()[7..], "the tail is random");
        }
        assert_eq!(classify(&[0x5a; SALT_LEN]), SaltKind::Plain);
        assert_eq!(classify(b"COF\x02\x12\x03\x01123456789"), SaltKind::Plain, "another version byte is not ours");
        // The magic with parameters outside what this version does.
        for bad in [
            Argon2Params { memory_log2: MIN_MEMORY_LOG2 - 1, passes: 3, lanes: 1 },
            Argon2Params { memory_log2: MAX_MEMORY_LOG2 + 1, passes: 3, lanes: 1 },
            Argon2Params { memory_log2: 18, passes: 0, lanes: 1 },
            Argon2Params { memory_log2: 18, passes: MAX_PASSES + 1, lanes: 1 },
            Argon2Params { memory_log2: 18, passes: 3, lanes: 0 },
            Argon2Params { memory_log2: 18, passes: 3, lanes: MAX_LANES + 1 },
        ] {
            assert_eq!(classify(&salt_for(bad)), SaltKind::Unsupported);
            assert!(bad.new_salt().is_err());
            assert!(derive("x", &salt_for(bad), bad).is_err());
        }
    }

    #[test]
    fn memory_option_takes_powers_of_two_in_range() {
        assert_eq!(Argon2Params::with_memory(256 << 20).unwrap(), Argon2Params::default());
        assert_eq!(Argon2Params::with_memory(64 << 20).unwrap().memory_log2, 16);
        assert_eq!(Argon2Params::with_memory(2 << 30).unwrap().memory_log2, 21);
        for bad in [0, 1, 1000, 32 << 20, 100 << 20, 4u64 << 30, u64::MAX] {
            let err = Argon2Params::with_memory(bad).unwrap_err().to_string();
            assert!(err.contains("64 MiB") && err.contains("2 GiB"), "{err}");
        }
        assert_eq!(Argon2Params::default().describe(), "256 MiB, 3 passes");
        assert_eq!(Argon2Params { memory_log2: 20, passes: 1, lanes: 4 }.describe(), "1 GiB, 1 pass, 4 lanes");
    }

    #[test]
    fn raw_key_literals_are_what_sqlcipher_parses() {
        let key = [0xabu8; KEY_LEN];
        let salt = *b"COF\x03\x12\x03\x01\x00\x01\x02\x03\x04\x05\x06\x07\x08";
        let bare = raw_key_literal(&key, None);
        assert_eq!(bare.len(), 2 * KEY_LEN + 3);
        assert_eq!(&**bare, &format!("x'{}'", "ab".repeat(32)));
        let salted = raw_key_literal(&key, Some(&salt));
        assert_eq!(salted.len(), 2 * (KEY_LEN + SALT_LEN) + 3);
        assert_eq!(&**salted, &format!("x'{}434f4603120301000102030405060708'", "ab".repeat(32)));
    }
}
