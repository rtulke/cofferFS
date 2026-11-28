//! What the container is actually keyed with, and how good it is.
//!
//! Without a keyfile that is the password as typed. With one, the password
//! and the keyfile are folded into a single passphrase first (`combine`),
//! and SQLCipher gets that - still through its own PBKDF2, exactly as for
//! a plain password. Nothing in the container says which of the two it
//! was: a container made with a keyfile simply does not open without it.
//!
//! Also the weak-password warning for `create` and `passwd`.

use anyhow::{bail, Context, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Marks a combined passphrase and versions the way it is built, so the
/// construction can change one day without two schemes colliding.
const COMBINED_PREFIX: &str = "coffer-keyfile-v1:";

/// Size of a keyfile coffer generates itself. Any file works as a keyfile
/// (it is hashed as a whole); this is merely more than enough randomness.
const GENERATED_KEYFILE_BYTES: usize = 64;

pub type KeyfileHash = Zeroizing<[u8; 32]>;

/// SHA-256 over the whole file, read as raw bytes - unlike a password file
/// there is no "first line": every byte counts, trailing newline included.
pub fn hash_keyfile(path: &Path) -> Result<KeyfileHash> {
    let mut file = std::fs::File::open(path).with_context(|| format!("opening keyfile {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).with_context(|| format!("reading keyfile {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    if total == 0 {
        bail!("keyfile {} is empty", path.display());
    }
    Ok(Zeroizing::new(hasher.finalize().into()))
}

/// Writes a new keyfile of random bytes, mode 0600. Refuses to overwrite:
/// replacing a keyfile that some container depends on would lock it for good.
pub fn generate_keyfile(path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut random = Zeroizing::new([0u8; GENERATED_KEYFILE_BYTES]);
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut *random))
        .context("reading /dev/urandom")?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating keyfile {}", path.display()))?;
    file.write_all(&*random).and_then(|()| file.sync_all()).with_context(|| format!("writing keyfile {}", path.display()))?;
    // The name has to survive a power cut as well as the content: a
    // container is about to be keyed with this file.
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    Ok(())
}

/// The passphrase for a container that needs both: HMAC-SHA256 keyed with
/// the keyfile's hash over the password, in hex behind a fixed prefix.
/// Whoever lacks the keyfile faces a 256-bit unknown no matter how weak
/// the password is; whoever has it is back to guessing the password at
/// PBKDF2's price.
pub fn combine(password: &str, keyfile: &KeyfileHash) -> Zeroizing<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&**keyfile).expect("HMAC takes a key of any length");
    mac.update(password.as_bytes());
    let tag: Zeroizing<[u8; 32]> = Zeroizing::new(mac.finalize().into_bytes().into());
    let mut out = Zeroizing::new(String::with_capacity(COMBINED_PREFIX.len() + 64));
    out.push_str(COMBINED_PREFIX);
    for byte in tag.iter() {
        out.push(char::from_digit(u32::from(byte >> 4), 16).expect("nibble"));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).expect("nibble"));
    }
    out
}

/// Why `password` would not hold up against someone guessing offline, or
/// None if nothing obvious speaks against it. A heuristic on purpose: it
/// catches what is plainly too little (short, digits only, one kind of
/// character, a few characters repeated) and makes no claim beyond that -
/// passing it does not make a password good.
pub fn weakness(password: &str) -> Option<String> {
    let len = password.chars().count();
    if len < 12 {
        return Some(format!("it is only {len} characters long"));
    }
    let mut distinct: Vec<char> = password.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 6 {
        return Some(format!("it uses only {} different characters", distinct.len()));
    }
    if password.chars().all(|c| c.is_ascii_digit()) {
        return Some("it consists of digits only".to_string());
    }
    let kinds = [
        password.chars().any(|c| c.is_lowercase()),
        password.chars().any(|c| c.is_uppercase()),
        password.chars().any(|c| c.is_ascii_digit()),
        password.chars().any(|c| !c.is_alphanumeric()),
    ];
    if kinds.iter().filter(|&&k| k).count() == 1 && len < 20 {
        return Some(format!("it is {len} characters of a single kind (only letters of one case, say)"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_of(bytes: &[u8]) -> KeyfileHash {
        Zeroizing::new(Sha256::digest(bytes).into())
    }

    /// RFC 4231 test case 2 for HMAC-SHA256, to pin the construction: key
    /// "Jefe", data "what do ya want for nothing?". `combine` keys with the
    /// keyfile *hash*, so the vector is checked against the primitive and
    /// the format against a value derived the same way.
    #[test]
    fn combine_is_hmac_sha256_in_hex() {
        let mut mac = Hmac::<Sha256>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        let tag: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(
            tag.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let combined = combine("password", &hash_of(b"keyfile"));
        assert!(combined.starts_with("coffer-keyfile-v1:"));
        let hex = &combined["coffer-keyfile-v1:".len()..];
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        let mut mac = Hmac::<Sha256>::new_from_slice(&*hash_of(b"keyfile")).unwrap();
        mac.update(b"password");
        let expected: [u8; 32] = mac.finalize().into_bytes().into();
        assert_eq!(hex, expected.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }

    #[test]
    fn combine_depends_on_both_inputs() {
        let base = combine("password", &hash_of(b"keyfile"));
        assert_eq!(*base, *combine("password", &hash_of(b"keyfile")));
        assert_ne!(*base, *combine("password2", &hash_of(b"keyfile")));
        assert_ne!(*base, *combine("password", &hash_of(b"keyfile2")));
        assert_ne!(&**base, "password");
    }

    #[test]
    fn keyfiles_are_hashed_whole_and_generated_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("coffer-secret-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        let _ = std::fs::remove_file(&path);

        generate_keyfile(&path).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), GENERATED_KEYFILE_BYTES as u64);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(generate_keyfile(&path).is_err(), "must not overwrite an existing keyfile");
        let first = hash_keyfile(&path).unwrap();
        assert_eq!(*first, *hash_keyfile(&path).unwrap());

        // A trailing newline is part of a keyfile, unlike a password file.
        let a = dir.join("a");
        let b = dir.join("b");
        std::fs::write(&a, b"same").unwrap();
        std::fs::write(&b, b"same\n").unwrap();
        assert_eq!(*hash_keyfile(&a).unwrap(), *hash_of(b"same"));
        assert_ne!(*hash_keyfile(&a).unwrap(), *hash_keyfile(&b).unwrap());

        std::fs::write(&a, b"").unwrap();
        assert!(hash_keyfile(&a).is_err(), "an empty keyfile is refused");
        assert!(hash_keyfile(&dir.join("missing")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn weakness_catches_the_obvious_and_nothing_else() {
        assert!(weakness("hunter2").is_some(), "short");
        assert!(weakness("elevenchars").is_some(), "11 characters");
        assert!(weakness("123456789012345678901234").is_some(), "digits only");
        assert!(weakness("aaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_some(), "one character repeated");
        assert!(weakness("abababababababababab").is_some(), "two characters repeated");
        assert!(weakness("lowercaseonly").is_some(), "one kind, under 20");
        assert!(weakness("UPPERCASEONLYHERE").is_some(), "one kind, under 20");

        assert!(weakness("correct horse battery staple").is_none(), "a passphrase");
        assert!(weakness("alllowercasebutlongenough").is_none(), "one kind, but 25 characters");
        assert!(weakness("Tr0ub4dor&3xyz").is_none(), "mixed and 14 long");
        assert!(weakness("integration-test-password").is_none());
        // Counted in characters, not bytes: twelve umlauts are twelve.
        assert_eq!(weakness("äöüäöüäöüäö").unwrap(), "it is only 11 characters long");
    }
}
