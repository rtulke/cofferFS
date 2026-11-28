mod completions;
mod config;
mod db;
mod fs;
mod ipc;
mod kdf;
mod progress;
mod secret;

use anyhow::{bail, Context, Result};
use config::{Config, Vault};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// coffer - growable encrypted containers, mountable as a normal user.
#[derive(Parser)]
#[command(
    name = "coffer",
    version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("COFFER_GIT_HASH"), ")")
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new container file
    Create {
        file: PathBuf,
        /// Optional ceiling, e.g. 10G (default: unlimited, grows until host disk is full)
        #[arg(long)]
        max_size: Option<String>,
        /// Read the password from this file instead of prompting
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Run this shell command and use the first line of its output as the
        /// password, e.g. `secret-tool lookup coffer work` or `pass show coffer/work`
        #[arg(long, value_name = "CMD", conflicts_with = "password_file")]
        password_command: Option<String>,
        /// Require this file in addition to the password to open the
        /// container (a second factor). Any existing file works; if FILE
        /// does not exist it is created with random content. Keep a copy:
        /// without it the container cannot be opened
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// How the key is derived from the password: `argon2id` (default,
        /// memory-hard) or `pbkdf2`, for a container that coffer 0.2.2 or
        /// older must still be able to open
        #[arg(long, value_enum, value_name = "KDF", default_value = "argon2id")]
        kdf: KdfChoice,
        /// Memory Argon2id uses for every password check: 64M, 128M, 256M
        /// (default), 512M, 1G or 2G. More costs an attacker more and needs
        /// that much free RAM on every machine that opens the container
        #[arg(long, value_name = "SIZE")]
        kdf_memory: Option<String>,
        /// Also register the new container under this alias in ~/.coffer/config
        /// (together with --mountpoint), so `coffer mount ALIAS` works from then on
        #[arg(long, value_name = "ALIAS", requires = "mountpoint")]
        save: Option<String>,
        /// Mountpoint to register along with --save
        #[arg(long, value_name = "DIR", requires = "save")]
        mountpoint: Option<PathBuf>,
        /// Store "let the kernel enforce the permission bits" with --save,
        /// so every `coffer mount ALIAS` mounts with it (see mount --enforce-permissions)
        #[arg(long, requires = "save")]
        enforce_permissions: bool,
    },
    /// Mount a container as the current user
    Mount {
        /// Container file, or the alias of a vault registered in ~/.coffer/config.
        /// With no arguments at all: the one registered vault, or a menu if there are several
        target: Option<String>,
        /// Where to mount it - required for a file, taken from the config for an alias
        mountpoint: Option<PathBuf>,
        /// Also register this file + mountpoint (and the options given here) under
        /// ALIAS in ~/.coffer/config, same as `coffer add`
        #[arg(long, value_name = "ALIAS", requires = "mountpoint")]
        save: Option<String>,
        /// Stay in the foreground instead of daemonizing
        #[arg(long)]
        foreground: bool,
        /// Auto-unmount after this long with no filesystem activity, e.g. 30m, 2h (default: never)
        #[arg(long)]
        idle_timeout: Option<String>,
        /// Auto-compact (VACUUM) after this long idle, but only if there's a
        /// meaningful amount of reclaimable space (default: never)
        #[arg(long)]
        compact_on_idle: Option<String>,
        /// Read the password from this file instead of prompting
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Run this shell command and use the first line of its output as the
        /// password, e.g. `secret-tool lookup coffer work` or `pass show coffer/work`
        #[arg(long, value_name = "CMD", conflicts_with = "password_file")]
        password_command: Option<String>,
        /// Second factor: the file this container was created with via
        /// `create --keyfile`; it opens only with both
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Mount read-only: the container is opened read-only and every
        /// write is refused with EROFS (also: --ro)
        #[arg(short = 'r', long, visible_alias = "ro")]
        read_only: bool,
        /// Append the mount's own messages (idle unmount, auto-compact,
        /// errors) to FILE - a daemonized mount otherwise has nowhere to
        /// print them
        #[arg(short = 'l', long, value_name = "FILE")]
        log: Option<PathBuf>,
        /// Let the kernel enforce the permission bits stored in the container
        /// instead of only reporting them (FUSE default_permissions)
        #[arg(long)]
        enforce_permissions: bool,
        /// How the mount locks the container file: `auto` (default) holds the
        /// locks for the whole mount on a network filesystem such as NFS and
        /// locks per operation everywhere else; `exclusive` / `normal` force one
        #[arg(long, value_enum, value_name = "MODE")]
        locking: Option<db::Locking>,
    },
    /// Unmount a container
    Umount {
        /// Mountpoint, or the alias of a registered vault. With no argument: the
        /// one registered vault that is currently mounted, or a menu if several are
        target: Option<String>,
    },
    /// Register a container + mountpoint under an alias in ~/.coffer/config
    Add {
        /// Name to use with `coffer mount ALIAS` etc. (letters, digits, '-', '_', '.')
        alias: String,
        /// Existing container file
        file: PathBuf,
        /// Directory to mount it at (created on mount if missing)
        mountpoint: PathBuf,
        /// Default --idle-timeout for `coffer mount ALIAS`
        #[arg(long, value_name = "DURATION")]
        idle_timeout: Option<String>,
        /// Default --compact-on-idle for `coffer mount ALIAS`
        #[arg(long, value_name = "DURATION")]
        compact_on_idle: Option<String>,
        /// Default --password-file for `coffer mount ALIAS`
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
        /// Default --password-command for `coffer mount ALIAS`
        #[arg(long, value_name = "CMD", conflicts_with = "password_file")]
        password_command: Option<String>,
        /// Default --keyfile for this vault, for `coffer mount ALIAS` and
        /// every other command given the alias
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Default --log for `coffer mount ALIAS`
        #[arg(long, value_name = "FILE")]
        log_file: Option<PathBuf>,
        /// Always mount this vault read-only (same as --read-only on every mount)
        #[arg(long)]
        read_only: bool,
        /// Always enforce the permission bits for this vault
        #[arg(long)]
        enforce_permissions: bool,
        /// Default --locking for `coffer mount ALIAS`
        #[arg(long, value_enum, value_name = "MODE")]
        locking: Option<db::Locking>,
    },
    /// Forget a registered alias (the container file itself is left untouched)
    Remove { alias: String },
    /// List the registered vaults and whether each is currently mounted
    List,
    /// Verify integrity without modifying the container
    Check {
        /// Container file, or the alias of a registered vault
        file: String,
        /// Read the password from this file instead of prompting
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Run this shell command and use the first line of its output as the
        /// password, e.g. `secret-tool lookup coffer work` or `pass show coffer/work`
        #[arg(long, value_name = "CMD", conflicts_with = "password_file")]
        password_command: Option<String>,
        /// Second factor: the file this container was created with via
        /// `create --keyfile`; it opens only with both
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
    },
    /// Make a consistent copy (safe even while mounted)
    Backup {
        /// Container file, or the alias of a registered vault
        file: String,
        dest: PathBuf,
        /// Read the password from this file instead of prompting
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Run this shell command and use the first line of its output as the
        /// password, e.g. `secret-tool lookup coffer work` or `pass show coffer/work`
        #[arg(long, value_name = "CMD", conflicts_with = "password_file")]
        password_command: Option<String>,
        /// Second factor: the file this container was created with via
        /// `create --keyfile`; it opens only with both
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
    },
    /// Change the container password
    Passwd {
        /// Container file, or the alias of a registered vault
        file: String,
        /// Read the current password from this file instead of prompting
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Run this shell command and use the first line of its output as the
        /// password, e.g. `secret-tool lookup coffer work` or `pass show coffer/work`
        #[arg(long, value_name = "CMD", conflicts_with = "password_file")]
        password_command: Option<String>,
        /// The keyfile the container needs now, if it has one
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Switch to this keyfile (created with random content if it does
        /// not exist) - also the way to add one to a container without
        #[arg(long, value_name = "FILE", conflicts_with = "remove_keyfile")]
        new_keyfile: Option<PathBuf>,
        /// Drop the keyfile: afterwards the password alone opens the container
        #[arg(long)]
        remove_keyfile: bool,
        /// Read the new password from this file instead of prompting
        #[arg(long)]
        new_password_file: Option<PathBuf>,
    },
    /// Show container stats
    Info {
        /// Container file, or the alias of a registered vault
        file: String,
        /// Read the password from this file instead of prompting
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Run this shell command and use the first line of its output as the
        /// password, e.g. `secret-tool lookup coffer work` or `pass show coffer/work`
        #[arg(long, value_name = "CMD", conflicts_with = "password_file")]
        password_command: Option<String>,
        /// Second factor: the file this container was created with via
        /// `create --keyfile`; it opens only with both
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
    },
    /// Reclaim disk space after deletions (VACUUM); refuses to run against a mounted container
    Compact {
        /// Container file, or the alias of a registered vault
        file: String,
        /// Read the password from this file instead of prompting
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Run this shell command and use the first line of its output as the
        /// password, e.g. `secret-tool lookup coffer work` or `pass show coffer/work`
        #[arg(long, value_name = "CMD", conflicts_with = "password_file")]
        password_command: Option<String>,
        /// Second factor: the file this container was created with via
        /// `create --keyfile`; it opens only with both
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
    },
    /// Move a container to Argon2id key derivation (container format 3).
    /// Writes a re-keyed copy, verifies it, and only then puts it in place;
    /// the container as it was is kept beside it
    Upgrade {
        /// Container file, or the alias of a registered vault
        file: String,
        /// Read the password from this file instead of prompting
        #[arg(long)]
        password_file: Option<PathBuf>,
        /// Run this shell command and use the first line of its output as the
        /// password, e.g. `secret-tool lookup coffer work` or `pass show coffer/work`
        #[arg(long, value_name = "CMD", conflicts_with = "password_file")]
        password_command: Option<String>,
        /// The keyfile the container needs, if it has one
        #[arg(long, value_name = "FILE")]
        keyfile: Option<PathBuf>,
        /// Memory for Argon2id: 64M, 128M, 256M (default), 512M, 1G or 2G.
        /// Also changes it for a container that already uses Argon2id
        #[arg(long, value_name = "SIZE")]
        kdf_memory: Option<String>,
    },
    /// Print a shell completion script to stdout
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum KdfChoice {
    Argon2id,
    Pbkdf2,
}

/// `--kdf` and `--kdf-memory` as one decision.
fn kdf_from_flags(choice: KdfChoice, memory: Option<&str>) -> Result<db::Kdf> {
    match (choice, memory) {
        (KdfChoice::Pbkdf2, None) => Ok(db::Kdf::Pbkdf2),
        (KdfChoice::Pbkdf2, Some(_)) => bail!("--kdf-memory only applies to --kdf argon2id"),
        (KdfChoice::Argon2id, None) => Ok(db::Kdf::Argon2id(kdf::Argon2Params::default())),
        (KdfChoice::Argon2id, Some(m)) => {
            Ok(db::Kdf::Argon2id(kdf::Argon2Params::with_memory(parse_size(m).context("--kdf-memory")?)?))
        }
    }
}

fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim().to_uppercase();
    let (num, mult) = match s.chars().last() {
        Some('K') => (&s[..s.len() - 1], 1024u64),
        Some('M') => (&s[..s.len() - 1], 1024u64.pow(2)),
        Some('G') => (&s[..s.len() - 1], 1024u64.pow(3)),
        Some('T') => (&s[..s.len() - 1], 1024u64.pow(4)),
        _ => (s.as_str(), 1u64),
    };
    let value: f64 = num.parse().context("invalid size")?;
    // A negative value would otherwise saturate to 0 on the cast below -
    // which this codebase treats as "unlimited", the exact opposite of a
    // safety ceiling someone typed a negative number for by mistake.
    if !value.is_finite() || value < 0.0 {
        bail!("invalid size: {s} (must be a non-negative number)");
    }
    Ok((value * mult as f64) as u64)
}

fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1u64),
        Some('m') => (&s[..s.len() - 1], 60u64),
        Some('h') => (&s[..s.len() - 1], 3600u64),
        Some('d') => (&s[..s.len() - 1], 86400u64),
        _ => (s, 1u64),
    };
    let value: f64 = num.parse().context("invalid duration")?;
    // Duration::from_secs_f64 panics outright on a negative/NaN/infinite
    // value - which, with this project's `panic = "abort"` release profile,
    // means a single mistyped flag (e.g. --idle-timeout=-5m) would abort
    // the whole process instead of producing a normal CLI error.
    let secs = value * mult as f64;
    if !secs.is_finite() || secs < 0.0 {
        bail!("invalid duration: {s} (must be a non-negative number)");
    }
    Ok(Duration::from_secs_f64(secs))
}

/// Prompts on the real TTY when there is one (masked input); falls back to a
/// plain-text stdin read when stdin isn't a terminal (e.g. piped/scripted use).
// Every buffer that ever holds a password is `Zeroizing`: overwritten with
// zeros when dropped, so it doesn't linger in freed heap memory (which a
// later allocation, a core dump or a swapped-out page could expose).
fn read_one(prompt: &str) -> Result<Zeroizing<String>> {
    use std::io::{IsTerminal, Write};
    if std::io::stdin().is_terminal() {
        Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
    } else {
        eprint!("{prompt}");
        std::io::stderr().flush().ok();
        let mut line = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line)?;
        Ok(Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_string()))
    }
}

fn read_password(confirm: bool) -> Result<Zeroizing<String>> {
    let pw = read_one("Container password: ")?;
    if pw.is_empty() {
        bail!("empty password refused");
    }
    if confirm {
        let pw2 = read_one("Confirm password: ")?;
        if *pw != *pw2 {
            bail!("passwords did not match");
        }
    }
    Ok(pw)
}

/// A password file is its own confirmation (there's nothing to retype
/// against), so `confirm` only applies to the interactive fallback.
fn read_password_source(
    password_file: Option<&Path>,
    password_command: Option<&str>,
    confirm: bool,
) -> Result<Zeroizing<String>> {
    if let Some(cmd) = password_command {
        if password_file.is_some() {
            bail!("password_file and password_command are both set - use one");
        }
        return read_password_from_command(cmd);
    }
    let Some(path) = password_file else {
        return read_password(confirm);
    };
    warn_if_world_readable(path);
    let content = Zeroizing::new(std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?);
    // Only the first line, matching read_one()'s stdin-piped fallback
    // (which reads exactly one line via read_line) - reading the whole file
    // would silently fold an accidental extra line (a trailing comment, a
    // stray blank line) into the password instead of just the line the
    // user actually meant.
    let pw = Zeroizing::new(content.lines().next().unwrap_or("").to_string());
    if pw.is_empty() {
        bail!("empty password in {}", path.display());
    }
    Ok(pw)
}

/// Runs `cmd` through `sh -c` and takes the first line of its stdout as
/// the password - the way gocryptfs's -extpass works, so any secret store
/// with a command-line client fits: `secret-tool lookup coffer work`
/// (GNOME Keyring / KDE Wallet), `pass show coffer/work`, `op read ...`
/// (1Password), `bw get password ...` (Bitwarden), or a GUI prompt such as
/// `zenity --password`. stdin is closed so a command that would prompt
/// fails instead of hanging; stderr passes through so its errors are seen.
/// The password never appears on a command line or in a file this way.
fn read_password_from_command(cmd: &str) -> Result<Zeroizing<String>> {
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::inherit())
        .output()
        .with_context(|| format!("running password command {cmd:?}"))?;
    let stdout = Zeroizing::new(output.stdout);
    if !output.status.success() {
        bail!("password command {cmd:?} failed: {}", output.status);
    }
    let first = stdout.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let pw = Zeroizing::new(
        String::from_utf8(first.strip_suffix(b"\r").unwrap_or(first).to_vec())
            .context("password command printed invalid UTF-8")?,
    );
    if pw.is_empty() {
        bail!("password command {cmd:?} printed nothing");
    }
    Ok(pw)
}

/// The passphrase the container is keyed with: the password alone, or the
/// password folded together with a keyfile (see secret.rs). The keyfile is
/// read first, so a wrong path fails before anyone has typed a password.
fn read_secret(
    password_file: Option<&Path>,
    password_command: Option<&str>,
    keyfile: Option<&Path>,
    confirm: bool,
) -> Result<Zeroizing<String>> {
    let keyfile = keyfile.map(load_keyfile).transpose()?;
    let password = read_password_source(password_file, password_command, confirm)?;
    Ok(with_keyfile(password, keyfile.as_ref()))
}

fn with_keyfile(password: Zeroizing<String>, keyfile: Option<&secret::KeyfileHash>) -> Zeroizing<String> {
    match keyfile {
        Some(hash) => secret::combine(&password, hash),
        None => password,
    }
}

fn load_keyfile(path: &Path) -> Result<secret::KeyfileHash> {
    if !path.exists() {
        bail!("keyfile {}: no such file", path.display());
    }
    warn_if_world_readable(path);
    secret::hash_keyfile(path)
}

/// A container cannot be its own keyfile, nor can anything SQLite keeps
/// beside it: keying rewrites those files, so the keyfile they were when
/// they were hashed is gone the moment the container is written - at the
/// latest when the write-ahead log is folded in, after every check has
/// passed. Refused where a container is bound to a keyfile.
fn refuse_container_as_keyfile(keyfile: &Path, container: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let same = |a: &Path, b: &Path| {
        let identity = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
        match (identity(a), identity(b)) {
            (Some(a), Some(b)) => a == b,
            // Not both there yet (create): the same path is the same file.
            _ => matches!((std::path::absolute(a), std::path::absolute(b)), (Ok(a), Ok(b)) if a == b),
        }
    };
    if std::iter::once(container.to_path_buf()).chain(side_files(container)).any(|part| same(keyfile, &part)) {
        bail!(
            "{} is the container itself (or one of its own files) - it cannot be its own keyfile",
            keyfile.display()
        );
    }
    Ok(())
}

/// The passphrase as a later command will compute it: the keyfile read
/// from disk again, not the hash taken earlier. What `create` and `passwd`
/// verify with - a keyfile that is not the same on a second read (one that
/// is being written, or the container itself) must fail here, while there
/// is still a way back, and not the next time the user needs their data.
fn secret_from_disk(password: &Zeroizing<String>, keyfile: Option<&Path>) -> Result<Zeroizing<String>> {
    let hash = keyfile.map(secret::hash_keyfile).transpose()?;
    Ok(with_keyfile(password.clone(), hash.as_ref()))
}

/// For `create --keyfile` and `passwd --new-keyfile`, the two places that
/// bind a container to a keyfile: one that does not exist yet is generated.
/// Called only once the password is in hand, so an aborted prompt leaves no
/// stray keyfile behind.
fn load_or_generate_keyfile(path: &Path) -> Result<secret::KeyfileHash> {
    if !path.exists() {
        secret::generate_keyfile(path)?;
        println!(
            "coffer: generated keyfile {0} - keep a copy somewhere safe: without it the \
container cannot be opened, not even with the right password",
            path.display()
        );
    }
    load_keyfile(path)
}

/// A warning, never a refusal: the choice of password stays the user's.
fn warn_if_weak(password: &str) {
    if let Some(reason) = secret::weakness(password) {
        eprintln!(
            "coffer: warning: weak password - {reason}. Whoever gets hold of the container \
file can try passwords offline, as fast as their hardware allows; a passphrase of five or \
more random words holds up against that. Continuing anyway."
        );
    }
}

/// The keyfile for a command given "a container or an alias": the flag if
/// there is one, else what the registry stores for that alias.
fn resolve_keyfile(arg: &str, keyfile: Option<PathBuf>) -> Result<Option<PathBuf>> {
    if keyfile.is_some() || looks_like_path(arg) {
        return Ok(keyfile);
    }
    Ok(Config::load()?.get(arg)?.and_then(|vault| vault.keyfile))
}

#[cfg(unix)]
fn warn_if_world_readable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.permissions().mode() & 0o077 != 0 {
            eprintln!(
                "warning: {} is readable by others - consider: chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }
}

fn cmd_create(
    file: &Path,
    max_size: Option<String>,
    password_file: Option<&Path>,
    password_command: Option<&str>,
    keyfile: Option<&Path>,
    kdf: db::Kdf,
) -> Result<()> {
    let max_size = max_size.map(|s| parse_size(&s)).transpose()?.unwrap_or(0);
    // create_container refuses this too, but by then a keyfile may have
    // been generated for a container that was never made.
    if file.exists() {
        bail!("{} already exists", file.display());
    }
    if let Some(path) = keyfile {
        refuse_container_as_keyfile(path, file)?;
    }
    // An existing keyfile is read before the prompt, so a bad one fails
    // early; a new one is generated only after it (load_or_generate_keyfile).
    let existing_keyfile = keyfile.filter(|k| k.exists()).map(load_keyfile).transpose()?;
    let password = read_password_source(password_file, password_command, true)?;
    warn_if_weak(&password);
    let keyfile_hash = match (existing_keyfile, keyfile) {
        (Some(hash), _) => Some(hash),
        (None, Some(path)) => Some(load_or_generate_keyfile(path)?),
        (None, None) => None,
    };
    let secret = with_keyfile(password.clone(), keyfile_hash.as_ref());
    let key = db::Key::for_new_container(&secret, kdf)?;
    db::create_container(file, &key, max_size)?;
    // Opened once more the way every later command will open it - from the
    // password and the keyfile as it is on disk now, by way of the salt the
    // new file really starts with. A container that cannot be opened again
    // must not be left looking finished, to be filled with data and found
    // out later.
    let reopened = secret_from_disk(&password, keyfile)
        .and_then(|secret| db::unlock(file, None, &secret))
        .and_then(|candidates| db::open_container(file, &candidates, true).map(|(_, key)| key.kdf));
    if !matches!(reopened, Ok(found) if found == kdf) {
        remove_with_side_files(file);
        match reopened {
            Ok(found) => bail!("the new container reports {} instead of {}; removed it again", found.describe(), kdf.describe()),
            Err(e) => return Err(e.context("the new container could not be opened again; removed it")),
        }
    }
    if max_size > 0 {
        println!("coffer: created {} (grows automatically up to {} bytes)", file.display(), max_size);
    } else {
        println!("coffer: created {} (grows automatically, no ceiling)", file.display());
    }
    println!("coffer: key derivation: {}", kdf.describe());
    if let Some(path) = keyfile {
        println!("coffer: it opens only together with the keyfile {} (--keyfile)", path.display());
    }
    Ok(())
}

/// A container file and what SQLite may have left beside it.
fn side_files(file: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = file.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    })
}

fn remove_with_side_files(file: &Path) {
    let _ = std::fs::remove_file(file);
    for side in side_files(file) {
        let _ = std::fs::remove_file(side);
    }
}

/// Everything `mount` needs besides the two paths: the CLI flags, with a
/// registered vault's stored values (when mounting by alias) filling in
/// whatever the command line left unset.
struct MountOpts {
    foreground: bool,
    idle_timeout: Option<String>,
    compact_on_idle: Option<String>,
    password_file: Option<PathBuf>,
    password_command: Option<String>,
    keyfile: Option<PathBuf>,
    read_only: bool,
    log: Option<PathBuf>,
    enforce_permissions: bool,
    locking: Option<db::Locking>,
}

impl MountOpts {
    fn with_defaults_from(mut self, vault: &Vault) -> MountOpts {
        self.idle_timeout = self.idle_timeout.or_else(|| vault.idle_timeout.clone());
        self.compact_on_idle = self.compact_on_idle.or_else(|| vault.compact_on_idle.clone());
        // A --password-file on the command line also silences a stored
        // password_command, and vice versa: the flag given wins as a whole,
        // so the two never end up combined from different sources.
        if self.password_file.is_none() && self.password_command.is_none() {
            self.password_file = vault.password_file.clone();
            self.password_command = vault.password_command.clone();
        }
        self.keyfile = self.keyfile.or_else(|| vault.keyfile.clone());
        self.log = self.log.or_else(|| vault.log_file.clone());
        // A stored read_only or enforce_permissions can only add
        // restriction; there is no flag to override either back off, which
        // is the point of storing them. The way out, if a stored setting
        // locks you out of your own container, is to mount by path instead
        // of by alias - that never reads the registry.
        self.read_only = self.read_only || vault.read_only;
        self.enforce_permissions = self.enforce_permissions || vault.enforce_permissions;
        self.locking = self.locking.or(vault.locking);
        self
    }
}

/// The mount's log, if one was asked for: appended to, created with mode
/// 0600 (it can name container paths and, via error messages, mountpoints).
fn open_log(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("opening log file {}", path.display()))
}

/// Points stdout and stderr at `f` (for a foreground mount with --log; the
/// daemonized case hands the file to daemonize instead).
fn redirect_std_to(f: &std::fs::File) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: both descriptors are valid for the whole call.
        if unsafe { libc::dup2(f.as_raw_fd(), fd) } < 0 {
            return Err(std::io::Error::last_os_error()).context("redirecting output to the log file");
        }
    }
    Ok(())
}

/// The classic double fork into the background: the caller's shell gets
/// its prompt back, the mount keeps running detached from the terminal
/// and its session. stdin comes from /dev/null, stdout and stderr go to
/// the log file if there is one, else to /dev/null. Hand-rolled rather
/// than the `daemonize` crate, which is unmaintained (RUSTSEC-2025-0069)
/// and did exactly this much.
///
/// Must run while the process is still single-threaded - it is called
/// before the watcher threads are spawned, and that ordering is what makes
/// fork() safe here. The parent halves leave through `_exit`, so no Rust
/// destructor runs in them: dropping the FUSE session in a parent would
/// unmount the filesystem the child is about to serve.
fn daemonize(log: Option<&std::fs::File>) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: fork, setsid and umask are plain syscalls with no pointer
    // arguments, called in a single-threaded process (see above).
    unsafe {
        match libc::fork() {
            -1 => return Err(std::io::Error::last_os_error()).context("fork"),
            0 => {}
            _ => libc::_exit(0),
        }
        if libc::setsid() < 0 {
            return Err(std::io::Error::last_os_error()).context("setsid");
        }
        match libc::fork() {
            -1 => return Err(std::io::Error::last_os_error()).context("fork"),
            0 => {}
            _ => libc::_exit(0),
        }
        libc::umask(0o027);
    }
    std::env::set_current_dir("/").context("chdir /")?;
    let devnull = std::fs::OpenOptions::new().read(true).write(true).open("/dev/null")?;
    // SAFETY: both descriptors are valid for the whole call.
    if unsafe { libc::dup2(devnull.as_raw_fd(), libc::STDIN_FILENO) } < 0 {
        return Err(std::io::Error::last_os_error()).context("redirecting stdin");
    }
    redirect_std_to(log.unwrap_or(&devnull))
}

/// One timestamped line on stderr - which, in a mount started with --log,
/// is the log file.
fn log_line(msg: &str) {
    eprintln!("{} coffer: {msg}", strftime_local(std::time::SystemTime::now(), c"%Y-%m-%d %H:%M:%S"));
}

fn cmd_mount(file: &Path, mountpoint: &Path, opts: MountOpts) -> Result<()> {
    let idle_timeout = opts.idle_timeout.map(|s| parse_duration(&s)).transpose()?;
    let compact_on_idle = opts.compact_on_idle.map(|s| parse_duration(&s)).transpose()?;
    if opts.read_only && compact_on_idle.is_some() {
        bail!("--compact-on-idle needs a writable mount; drop it or --read-only");
    }
    let abs_file = file.canonicalize().with_context(|| file.display().to_string())?;
    if compact_on_idle.is_some() {
        // Must happen here, while this is still a single-threaded process.
        db::set_temp_dir_beside(&abs_file);
    }
    // Opened before the password prompt, so an unwritable log path fails
    // here rather than after the mount is already up.
    let log_file = opts.log.as_deref().map(open_log).transpose()?;

    // Acquired before even opening the database: if some other coffer
    // process already has this container locked (mounted, or a passwd/
    // compact in progress), fail immediately - before wasting a password
    // prompt, and critically before `open_db` below keys a connection that
    // could otherwise end up stale if a concurrent `passwd` rekeys the
    // container in the gap between us opening it and us locking it.
    let lock = db::lock_exclusive(&abs_file)?;

    // Checked before the password prompt: "mountpoint is not empty" is
    // worth knowing before typing a passphrase, not after.
    clear_dead_mount(mountpoint)?;
    std::fs::create_dir_all(mountpoint).with_context(|| format!("creating mountpoint {}", mountpoint.display()))?;
    if std::fs::read_dir(mountpoint)?.next().is_some() {
        bail!("mountpoint {} is not empty", mountpoint.display());
    }
    let abs_mountpoint = mountpoint.canonicalize()?;

    let locking = opts.locking.unwrap_or(db::Locking::Auto);
    if opts.read_only && locking == db::Locking::Exclusive {
        eprintln!("coffer: note: --locking exclusive does not apply to read-only mounts, using normal locking");
    }
    let exclusive = !opts.read_only && locking.exclusive_for(&abs_file);
    let secret =
        read_secret(opts.password_file.as_deref(), opts.password_command.as_deref(), opts.keyfile.as_deref(), false)?;
    // Derived once, here: the daemon's own connection further down is
    // keyed with the same key instead of running Argon2id a second time.
    let candidates = db::unlock(&abs_file, Some(&lock), &secret)?;
    drop(secret);
    // Opened normally even when the mount is to be exclusive: fcntl() locks
    // belong to a process and don't survive the daemonizing fork below, so
    // any connection opened here would go on believing it holds locks that
    // left with the parent. This one checks the container before mounting;
    // a daemon opens the one it serves from itself, further down.
    let (con, key) = db::open_container(file, &candidates, opts.read_only)?;
    // A read-only open cannot upgrade the container, and the filesystem
    // needs the version-2 tables. `info`, `check` and `backup` still work
    // on a version-1 container, so this only blocks the mount.
    if db::schema_version(&con).as_deref() != Some(db::SCHEMA_VERSION) {
        bail!(
            "{} still uses container format 1; mount it writable once (without --read-only) \
to upgrade it, or run `coffer compact` on it first",
            file.display()
        );
    }
    let max_size = db::read_max_size(&con);
    // Nothing else can open an exclusively held container, so the mount
    // itself takes `coffer backup` requests. Bound now, while a failure can
    // still be printed; without it the mount still works, only backups have
    // to wait for the unmount.
    let ipc_server = if exclusive {
        match ipc::bind(&abs_file) {
            Ok(server) => Some(server),
            Err(e) => {
                eprintln!("coffer: warning: no control socket ({e:#}) - `coffer backup` will not work while mounted");
                None
            }
        }
    } else {
        None
    };

    println!(
        "coffer: mounting {} at {}{}{}{}",
        file.display(),
        mountpoint.display(),
        if opts.read_only { " (read-only)" } else { "" },
        if opts.enforce_permissions { " (permissions enforced)" } else { "" },
        if exclusive { " (exclusive locking)" } else { "" }
    );

    let filesystem = fs::CofferFS::new(con, max_size, &abs_file, opts.read_only);
    // Grabbed before `filesystem` is moved into Session::new below - these
    // are just cloned Arc handles, independent of filesystem's ownership.
    let last_activity = filesystem.last_activity();
    let connection_handle = filesystem.connection_handle();
    let mut config = fuser::Config::default();
    config.mount_options = vec![
        fuser::MountOption::FSName("coffer".into()),
        fuser::MountOption::NoDev,
        fuser::MountOption::NoSuid,
    ];
    if opts.read_only {
        // Kernel-enforced: writes never even reach the FUSE loop. fs.rs
        // additionally refuses them itself, as a second line.
        config.mount_options.push(fuser::MountOption::RO);
    }
    if opts.enforce_permissions {
        // Without this the mode/uid/gid stored in the container are only
        // reported, never checked: a file with mode 000 still opens. With
        // it the kernel applies the ordinary Unix rules to what coffer
        // reports, exactly as it does for any other filesystem - including
        // the sticky bit and supplementary groups, which is why this is the
        // kernel's job and not something to reimplement in access().
        //
        // Off by default because it changes what an existing container can
        // do: files restored from a backup carry foreign uids and would
        // become unreadable, and a container created under one uid would
        // refuse its own root directory when mounted under another (another
        // machine, a stick). See REFERENCE.md.
        config.mount_options.push(fuser::MountOption::DefaultPermissions);
    }

    // Session::new() performs the actual mount(2) and the FUSE handshake
    // synchronously and returns a Result - deliberately done here, in the
    // foreground, before any daemonizing. `fuser::mount()` (Session::new +
    // .run() in one call) would otherwise hide a failure here: `mount`
    // normally daemonizes right after this point, and daemonize's double-
    // fork lets the original process exit(0) before the (grand)child has
    // done anything - so an error surfacing only after that fork would
    // vanish into the daemon's /dev/null stderr while the calling shell
    // already saw "success". Splitting it like this means a bad mountpoint,
    // a permissions race, or any other mount(2)-time failure is reported
    // normally, synchronously, with a real exit code.
    let session = fuser::Session::new(filesystem, &abs_mountpoint, &config).context("failed to mount")?;
    // From here on a SIGTERM, SIGINT or SIGHUP means "unmount", not "die
    // with the mount still in the mount table" (see spawn_signal_watcher).
    // Blocked now, in the only thread there is, so the mask is inherited by
    // the daemonizing forks and by every thread spawned afterwards.
    let termination_signals = block_termination_signals();

    if !opts.foreground {
        daemonize(log_file.as_ref())?;
    } else if let Some(f) = &log_file {
        redirect_std_to(f)?;
    }
    if log_file.is_some() {
        log_line(&format!(
            "mounted {} at {}{}",
            abs_file.display(),
            abs_mountpoint.display(),
            if opts.read_only { " (read-only)" } else { "" }
        ));
    }

    // Spawned only after daemonizing (when applicable): fork() does not
    // duplicate other threads into the child, only the calling thread - a
    // watcher thread started before the fork would simply not exist in the
    // daemonized process. The FUSE session itself survives the fork fine
    // (it's just an open file descriptor plus ordinary heap data, not a
    // thread), which is what makes splitting Session::new from .run() safe.
    spawn_signal_watcher(abs_mountpoint.clone(), termination_signals);
    if let Some(timeout) = idle_timeout {
        spawn_idle_watcher(abs_mountpoint.clone(), last_activity.clone(), timeout);
    }
    // A daemon needs a connection of its own, not just an exclusive mount:
    // the one opened above lost its fcntl() locks to the fork, among them
    // the shared lock on the -shm file that tells every other connection
    // the WAL index is in use. Without it the next `coffer info`, `check`
    // or `backup` takes itself for the only user, truncates the -shm the
    // daemon still has mapped, and the daemon dies of SIGBUS at its next
    // write. Swapped in before session.run(), so no FUSE request has been
    // handled yet. The old connection is closed first: while open it could
    // hold a lock the new one would then wait for.
    let mut ipc_server = ipc_server;
    if exclusive || !opts.foreground {
        let mut con = connection_handle.lock().unwrap();
        drop(std::mem::replace(&mut *con, rusqlite::Connection::open_in_memory()?));
        *con = if exclusive {
            match db::open_db_for_mount(&abs_file, key, false, true) {
                Ok(ex) => ex,
                Err(e) => {
                    log_line(&format!("exclusive locking failed ({e:#}), continuing with normal locking"));
                    ipc_server = None;
                    db::open_db(&abs_file, key, false)?
                }
            }
        } else {
            db::open_db(&abs_file, key, opts.read_only)?
        };
    }
    drop(candidates);
    let _socket = ipc_server.map(|server| server.spawn(connection_handle.clone()));
    if let Some(threshold) = compact_on_idle {
        spawn_compact_on_idle_watcher(connection_handle, last_activity, abs_file.clone(), threshold);
    }

    session.run()?;
    if log_file.is_some() {
        log_line(&format!("unmounted {}", abs_mountpoint.display()));
    }
    Ok(())
}

// A coffer mount whose daemon is gone (kill -9, a crash, a login session
// torn down around it) stays in the mount table, and everything that
// touches the mountpoint gets ENOTCONN - including the mkdir/stat pair in
// create_dir_all, which then reports a baffling "File exists". Nothing can
// be using such a mount, so the next mount onto it simply removes it.
//
// Found via mountinfo first, so the stat below only ever goes to one of
// coffer's own mounts; a mount that still answers is left alone.
fn clear_dead_mount(mountpoint: &Path) -> Result<()> {
    if !is_mounted(mountpoint, &coffer_mounts()) {
        return Ok(());
    }
    match std::fs::metadata(mountpoint) {
        Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => {}
        _ => return Ok(()),
    }
    eprintln!(
        "coffer: {} still carries the mount of a coffer daemon that is gone - removing it",
        mountpoint.display()
    );
    let (status, _) = run_unmount(mountpoint)?;
    if !status.success() {
        bail!(
            "could not remove the dead mount at {0}; try `coffer umount {0}` or `sudo umount -l {0}`",
            mountpoint.display()
        );
    }
    Ok(())
}

const TERMINATION_SIGNALS: [libc::c_int; 3] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];

/// Blocks the termination signals for the calling thread and returns the
/// set, for spawn_signal_watcher to wait on. Child processes are not
/// affected: std::process::Command starts them with an empty signal mask.
fn block_termination_signals() -> libc::sigset_t {
    // SAFETY: `set` is initialized by sigemptyset before any other use, and
    // all three calls only read or write that local.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in TERMINATION_SIGNALS {
            libc::sigaddset(&mut set, sig);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    }
}

// Turns a termination signal into an ordinary unmount. Without this a
// plain `kill`, a Ctrl-C on a --foreground mount or the SIGTERM a login
// session sends its processes on the way out ends the daemon on the spot:
// the mount stays behind dead (ENOTCONN for everything that touches it,
// see clear_dead_mount) and the WAL is never checkpointed. Unmounting
// instead lets session.run() return the way it does after `coffer umount`,
// so the connection is closed properly and the lock released.
//
// A dedicated thread in sigwait() rather than a signal handler: the signals
// are blocked in every thread (block_termination_signals ran before any
// was spawned), so they stay pending until this one collects them, and
// what runs then is ordinary code, free to fork fusermount3.
fn spawn_signal_watcher(mountpoint: PathBuf, signals: libc::sigset_t) {
    std::thread::spawn(move || loop {
        let mut sig: libc::c_int = 0;
        // SAFETY: both pointers are valid for the duration of the call.
        if unsafe { libc::sigwait(&signals, &mut sig) } != 0 {
            continue;
        }
        log_line(&format!("signal {sig}, unmounting {}", mountpoint.display()));
        // Looked up first: after a failed unmount this is what still gets
        // the request loop to end, so the container is at least closed
        // cleanly even if the mountpoint could not be detached.
        let connection = fuse_connection_id(&mountpoint);
        match run_unmount(&mountpoint) {
            Ok((status, _)) if status.success() => return,
            Ok((status, _)) => log_line(&format!("unmount of {} failed: {status}", mountpoint.display())),
            Err(e) => log_line(&format!("unmount of {} failed: {e}", mountpoint.display())),
        }
        let aborted = connection
            .is_some_and(|id| std::fs::write(format!("/sys/fs/fuse/connections/{id}/abort"), "1").is_ok());
        if aborted {
            return;
        }
        // Nothing left that would end the request loop: go the way the
        // signal would have taken the process anyway.
        std::process::exit(1);
    });
}

// Every handled FUSE call refreshes CofferFS::last_activity (see fs.rs); this
// just polls that shared counter and unmounts itself - as the same uid that
// mounted it - once it's been idle past the configured timeout. Poll interval
// is capped at 30s so the actual unmount never lags the deadline by more than
// that, regardless of how long the timeout itself is.
fn spawn_idle_watcher(mountpoint: PathBuf, last_activity: Arc<AtomicU64>, timeout: Duration) {
    let poll = timeout.min(Duration::from_secs(30)).max(Duration::from_secs(1));
    std::thread::spawn(move || loop {
        std::thread::sleep(poll);
        let idle_for = db::now_secs() - last_activity.load(Ordering::Relaxed) as f64;
        if idle_for >= timeout.as_secs_f64() {
            log_line(&format!(
                "idle for {}s (limit {}s), auto-unmounting {}",
                idle_for as u64,
                timeout.as_secs(),
                mountpoint.display()
            ));
            match run_unmount(&mountpoint) {
                Ok((status, _)) if !status.success() => {
                    log_line(&format!("auto-unmount of {} failed: {status}", mountpoint.display()));
                }
                Err(e) => {
                    log_line(&format!("auto-unmount of {} failed: {e}", mountpoint.display()));
                }
                Ok(_) => {}
            }
            return;
        }
    });
}

// Runs VACUUM once the mount has been idle for `threshold`, but only if
// there's a meaningful amount of freed-but-unreclaimed space to actually
// get back - most idle periods have nothing worth reclaiming (freed space
// is already being reused for future writes), so checking first avoids a
// pointless full-file rewrite. Uses the same connection/lock the FUSE loop
// itself uses, so it's automatically serialized with any live filesystem
// activity - safe, but a filesystem call that arrives mid-VACUUM will block
// until it finishes, same as any other write contending for that lock.
// Keeps running (doesn't exit after firing once), so a later idle period
// can reclaim space freed by deletions that happened since the last run.
fn spawn_compact_on_idle_watcher(
    con: Arc<std::sync::Mutex<rusqlite::Connection>>,
    last_activity: Arc<AtomicU64>,
    container_path: PathBuf,
    threshold: Duration,
) {
    const MIN_RECLAIM_BYTES: u64 = 64 * 1024 * 1024;
    const MIN_RECLAIM_FRACTION: f64 = 0.10;
    let poll = threshold.min(Duration::from_secs(30)).max(Duration::from_secs(1));
    std::thread::spawn(move || loop {
        std::thread::sleep(poll);
        let idle_for = db::now_secs() - last_activity.load(Ordering::Relaxed) as f64;
        if idle_for < threshold.as_secs_f64() {
            continue;
        }
        let Ok(on_disk) = std::fs::metadata(&container_path).map(|m| m.len()) else {
            continue;
        };
        let guard = con.lock().unwrap();
        // Re-check idle_for now that the lock is actually held: activity
        // could have resumed in the (however brief) gap between the check
        // above and acquiring this lock, and a VACUUM on a large container
        // holds fuser's single dispatch thread for its whole duration - so
        // this is worth re-verifying rather than compacting straight into a
        // just-resumed session.
        let idle_for = db::now_secs() - last_activity.load(Ordering::Relaxed) as f64;
        if idle_for < threshold.as_secs_f64() {
            continue;
        }
        let used: i64 = guard
            .query_row("SELECT COALESCE(SUM(size),0) FROM inodes", [], |r| r.get(0))
            .unwrap_or(0);
        let gap = on_disk.saturating_sub(used as u64);
        if gap < MIN_RECLAIM_BYTES || (gap as f64) < on_disk as f64 * MIN_RECLAIM_FRACTION {
            continue;
        }
        log_line(&format!(
            "idle with ~{gap} reclaimable bytes, compacting {}...",
            container_path.display()
        ));
        if let Err(e) = db::vacuum(&guard) {
            log_line(&format!("auto-compact failed: {e}"));
        }
    });
}

// A plain unmount can fail with "Device or resource busy" when something
// still references the mount - a shell cd'd into it, an editor with a file
// open, or (the sneaky one) a *different* user's desktop session: gvfs/
// tracker-style daemons watch every mount they can see, and a mountpoint
// under /tmp is visible to everyone who logs in after you. Escalating to a
// lazy unmount - detach the mountpoint now, finish cleanup once nothing
// still references it - resolves that without needing root: it's the same
// mounting-user permissions as the plain unmount, just a different kernel-
// side detach mode, so no sudo involved here.
//
// The catch with lazy: "once nothing still references it" can be never (a
// desktop session that stays logged in for days), and until then the coffer
// daemon keeps running, keeps the container open, and keeps the exclusive
// lock - which on an NFS home is visible on every other host, so `coffer
// mount` elsewhere fails with "already in use" while `coffer umount` here
// reported success. So after a successful lazy detach, the FUSE connection
// itself is aborted via /sys/fs/fuse/connections/<id>/abort: the kernel
// fails everything still open on it and the daemon's request loop ends the
// same way it does on a normal unmount, so it exits cleanly and the lock is
// released immediately. Whatever was still holding the mount gets I/O
// errors, which is the honest outcome of an unmount the user asked for.
// Returns the outcome and what the failing attempt printed (already shown
// on stderr), so the caller can tell a permission problem from the rest.
fn run_unmount(mountpoint: &Path) -> std::io::Result<(std::process::ExitStatus, String)> {
    // Looked up *before* detaching: once the lazy unmount has removed the
    // mountpoint from the mount table there's no way left to find out which
    // connection the daemon is sitting on.
    let connection = fuse_connection_id(mountpoint);

    // The plain attempt's own output is suppressed: if it fails it's usually
    // just "device or resource busy" en route to the lazy retry succeeding,
    // and showing that would look like a real error for what's actually a
    // routine escalation. If the lazy attempt fails too, its output is left
    // visible - that's a genuine failure worth seeing. In the C locale, so
    // cmd_umount can recognize a permission error in it.
    let lazy = |cmd: &mut std::process::Command| -> std::io::Result<(std::process::ExitStatus, String)> {
        let out = cmd.env("LC_ALL", "C").stdin(std::process::Stdio::null()).output()?;
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        eprint!("{stderr}");
        Ok((out.status, stderr))
    };
    let (status, stderr) = match which("fusermount3").or_else(|| which("fusermount")) {
        Some(fusermount) => {
            let status = std::process::Command::new(&fusermount)
                .arg("-u")
                .arg(mountpoint)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()?;
            if status.success() {
                return Ok((status, String::new()));
            }
            lazy(std::process::Command::new(&fusermount).arg("-u").arg("-z").arg(mountpoint))?
        }
        None => {
            let status = std::process::Command::new("umount")
                .arg(mountpoint)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()?;
            if status.success() {
                return Ok((status, String::new()));
            }
            lazy(std::process::Command::new("umount").arg("-l").arg(mountpoint))?
        }
    };
    if status.success() {
        if let Some(id) = connection {
            abort_fuse_connection(id, mountpoint);
        }
    }
    Ok((status, stderr))
}

// Every one of coffer's own FUSE mounts currently visible, as (mountpoint,
// connection id), from /proc/self/mountinfo: field 3 is the filesystem's
// `major:minor`, and the minor is what /sys/fs/fuse/connections/<id> is
// named after. Restricted to coffer's own mounts (source "coffer") so
// `coffer umount` pointed at somebody else's FUSE mount never aborts that.
// In mount-table order: for a path mounted over more than once, the entry
// listed last is the one currently visible there.
fn coffer_mounts() -> Vec<(String, u32)> {
    let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for line in mountinfo.lines() {
        // mount-id parent-id major:minor root mountpoint options [tags] - fstype source superopts
        let mut fields = line.split(' ');
        let (Some(_), Some(_), Some(devnum), Some(_), Some(mp)) =
            (fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let mut tail = match line.split(" - ").nth(1) {
            Some(rest) => rest.split(' '),
            None => continue,
        };
        let (Some(fstype), Some(source)) = (tail.next(), tail.next()) else {
            continue;
        };
        // fusermount3 registers the mount as type "fuse" with FSName as the
        // source ("coffer"); only a `subtype=` option would make the type
        // itself read "fuse.coffer", so accept both spellings.
        let ours = (fstype == "fuse" || fstype.starts_with("fuse.")) && source == "coffer";
        if !ours {
            continue;
        }
        if let Some(minor) = devnum.split(':').nth(1).and_then(|m| m.parse().ok()) {
            found.push((unescape_mountinfo(mp), minor));
        }
    }
    found
}

// The form a mountpoint takes in mountinfo, for matching against
// coffer_mounts(). Deliberately not stat()-based: stat on a FUSE mountpoint
// is itself a FUSE request, which blocks for good if the daemon behind it
// is wedged - precisely the situation `umount` gets reached for. So only
// the mountpoint's *parent* is canonicalized (symlinks resolved); the last
// path component is compared by name.
fn mount_key(mountpoint: &Path) -> Option<String> {
    let name = mountpoint.file_name()?;
    let parent = match mountpoint.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    Some(parent.canonicalize().ok()?.join(name).to_str()?.to_string())
}

// Kernel id of the FUSE connection behind one of coffer's own mounts; last
// match wins (see coffer_mounts).
fn fuse_connection_id(mountpoint: &Path) -> Option<u32> {
    let target = mount_key(mountpoint)?;
    coffer_mounts().into_iter().filter(|(mp, _)| *mp == target).map(|(_, id)| id).last()
}

fn is_mounted(mountpoint: &Path, mounts: &[(String, u32)]) -> bool {
    mount_key(mountpoint).is_some_and(|target| mounts.iter().any(|(mp, _)| *mp == target))
}

// Whether anything at all is mounted at `mountpoint` - not only coffer's
// own mounts, so `coffer umount` keeps unmounting any FUSE mount of yours.
// An unreadable mountinfo answers yes: then fusermount gets to decide.
fn is_mountpoint(mountpoint: &Path) -> bool {
    let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return true;
    };
    let Some(target) = mount_key(mountpoint) else {
        return false;
    };
    mountinfo.lines().filter_map(|line| line.split(' ').nth(4)).any(|mp| unescape_mountinfo(mp) == target)
}

// mountinfo escapes space, tab, newline and backslash in paths as \040,
// \011, \012 and \134 (octal), so a mountpoint like "/tmp/my vault" shows up
// as "/tmp/my\040vault" and has to be decoded before comparing.
fn unescape_mountinfo(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b)) {
            let code = (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0');
            out.push(code);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn abort_fuse_connection(id: u32, mountpoint: &Path) {
    let abort = format!("/sys/fs/fuse/connections/{id}/abort");
    match std::fs::write(&abort, "1") {
        Ok(()) => eprintln!(
            "coffer: {} was still in use by another process - detached it and aborted the \
FUSE connection, so the coffer daemon exits and releases the container now. Anything that \
still had files open there gets I/O errors from here on.",
            mountpoint.display()
        ),
        // The connection is already gone (daemon crashed and the kernel has
        // finished tearing it down) - the lazy detach was all that was
        // needed, nothing to warn about.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!(
            "coffer: {} was still in use by another process - detached it, but could not abort \
the FUSE connection ({abort}: {e}). Until whatever holds it lets go, the coffer daemon keeps \
running and keeps the container locked (also for mounts from other hosts, if it lives on a \
network filesystem). To force it:\n    echo 1 > {abort}",
            mountpoint.display()
        ),
    }
}

fn cmd_umount(target: Option<&str>) -> Result<()> {
    let mountpoint = match target {
        // A path needs no registry at all - so a broken config file can
        // never get in the way of unmounting something by path.
        Some(t) if looks_like_path(t) => PathBuf::from(t),
        Some(t) => match Config::load()?.get(t)? {
            Some(vault) => {
                if !is_mounted(&vault.mountpoint, &coffer_mounts()) {
                    bail!("'{}' is not mounted (its mountpoint is {})", vault.alias, vault.mountpoint.display());
                }
                println!("coffer: unmounting '{}' at {}", vault.alias, vault.mountpoint.display());
                vault.mountpoint
            }
            None if !is_mountpoint(Path::new(t)) => {
                bail!("'{t}' is neither mounted nor a registered vault (see `coffer list`)")
            }
            None => PathBuf::from(t),
        },
        None => {
            let vaults = Config::load()?.vaults()?;
            if vaults.is_empty() {
                bail!("no vaults registered (see `coffer add`) - give the mountpoint: coffer umount <mountpoint>");
            }
            let mounts = coffer_mounts();
            let mounted: Vec<Vault> = vaults.into_iter().filter(|v| is_mounted(&v.mountpoint, &mounts)).collect();
            if mounted.is_empty() {
                bail!("none of the registered vaults is currently mounted (see `coffer list`)");
            }
            let vault = pick_vault(mounted, "umount")?;
            println!("coffer: unmounting '{}' at {}", vault.alias, vault.mountpoint.display());
            vault.mountpoint
        }
    };
    // Asked here rather than left to fusermount, whose "entry for ... not
    // found in /etc/mtab" reads like a broken system, not like "nothing to do".
    if !is_mountpoint(&mountpoint) {
        bail!("{} is not mounted", mountpoint.display());
    }
    let (status, stderr) = run_unmount(&mountpoint)?;
    if !status.success() && (stderr.contains("Permission denied") || stderr.contains("Operation not permitted")) {
        hint_sudo_umount(&mountpoint);
    }
    std::process::exit(status.code().unwrap_or(1));
}

// fusermount3/fusermount is setuid-root and briefly runs as effective root to
// call umount2(); FUSE's default access check (fuser's SessionACL::Owner)
// only allows the exact mounting uid, not even root, so it can reject that
// even when the real caller is the mount's own owner - e.g. reliably
// reproducible when the mountpoint lives on an NFS home directory with
// root_squash. Plain `sudo umount` sidesteps this: real root calls umount2()
// directly, without going through that FUSE-side check at all.
fn hint_sudo_umount(mountpoint: &Path) {
    eprintln!(
        "If that failed with a permission error even though you're the one who \
mounted it, try:\n    sudo umount {}",
        mountpoint.display()
    );
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|p| p.is_file())
    })
}

// ---- the vault registry (~/.coffer/config) ----------------------------------

// Rule for every positional that accepts "a container or an alias": a bare
// word (no '/', not starting with '.' or '~') is looked up as an alias first;
// anything else is a path, so `./work` always means the file even if an
// alias `work` exists.
fn looks_like_path(arg: &str) -> bool {
    arg.contains('/') || arg.starts_with('.') || arg.starts_with('~')
}

/// For the commands that just take "a container": a registered alias
/// resolves to its file, anything else is the path as given.
fn resolve_container(arg: &str) -> Result<PathBuf> {
    if looks_like_path(arg) {
        return Ok(PathBuf::from(arg));
    }
    if let Some(vault) = Config::load()?.get(arg)? {
        return Ok(vault.file);
    }
    let path = PathBuf::from(arg);
    if !path.exists() {
        bail!("{arg}: no such file, and no registered vault by that alias (see `coffer list`)");
    }
    Ok(path)
}

/// Works out what `mount` was asked to mount: nothing at all (the registry
/// decides), an alias (optionally with a mountpoint override), or the
/// classic file + mountpoint pair, which never touches the registry.
fn plan_mount(target: Option<&str>, mountpoint: Option<PathBuf>, opts: MountOpts) -> Result<(PathBuf, PathBuf, MountOpts)> {
    let registered = match target {
        Some(t) if looks_like_path(t) => None,
        Some(t) => Config::load()?.get(t)?,
        None => {
            let vaults = Config::load()?.vaults()?;
            if vaults.is_empty() {
                bail!(
                    "no vaults registered yet. Either give the paths:\n    coffer mount <file> <mountpoint>\n\
add --save <alias> to that to register them, or register without mounting:\n    coffer add <alias> <file> <mountpoint>"
                );
            }
            Some(pick_vault(vaults, "mount")?)
        }
    };
    match (registered, target, mountpoint) {
        (Some(vault), _, mountpoint) => {
            let mountpoint = mountpoint.unwrap_or_else(|| vault.mountpoint.clone());
            let opts = opts.with_defaults_from(&vault);
            Ok((vault.file, mountpoint, opts))
        }
        (None, Some(file), Some(mountpoint)) => Ok((PathBuf::from(file), mountpoint, opts)),
        (None, Some(t), None) => bail!(
            "{t}: not a registered vault (see `coffer list`). To mount a container file, give its \
mountpoint too:\n    coffer mount {t} <mountpoint>"
        ),
        (None, None, _) => unreachable!("a missing target always resolves to a vault or an error above"),
    }
}

/// One candidate needs no asking. Several do: a numbered menu when there's
/// a terminal to ask on, an error pointing at the alias form otherwise.
fn pick_vault(mut candidates: Vec<Vault>, verb: &str) -> Result<Vault> {
    use std::io::{IsTerminal, Write};
    if candidates.len() == 1 {
        return Ok(candidates.remove(0));
    }
    if !std::io::stdin().is_terminal() {
        bail!(
            "{} registered vaults and no terminal to choose on - say which one: coffer {verb} <alias> \
(see `coffer list`)",
            candidates.len()
        );
    }
    let mounts = coffer_mounts();
    println!("Registered vaults:");
    print_vault_table(&candidates, &mounts, true);
    let question = if verb == "umount" { "Unmount" } else { "Mount" };
    loop {
        print!("\n{question} which one? [1-{}, or an alias; empty to abort] ", candidates.len());
        std::io::stdout().flush()?;
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line)? == 0 {
            bail!("aborted");
        }
        let answer = line.trim();
        if answer.is_empty() || answer == "q" {
            bail!("aborted");
        }
        if let Ok(n) = answer.parse::<usize>() {
            if (1..=candidates.len()).contains(&n) {
                return Ok(candidates.swap_remove(n - 1));
            }
        }
        if let Some(i) = candidates.iter().position(|v| v.alias == answer) {
            return Ok(candidates.swap_remove(i));
        }
        eprintln!("coffer: {answer:?} is neither a number from 1 to {} nor an alias", candidates.len());
    }
}

fn print_vault_table(vaults: &[Vault], mounts: &[(String, u32)], numbered: bool) {
    let mut header: Vec<String> =
        ["ALIAS", "MOUNTPOINT", "FILE", "SIZE", "MODIFIED", "STATUS"].iter().map(|h| h.to_string()).collect();
    if numbered {
        header.insert(0, String::new());
    }
    let mut rows = Vec::new();
    for (i, v) in vaults.iter().enumerate() {
        // Size and mtime come from the file itself, no password needed -
        // the creation date lives inside the container, behind the key.
        let (size, modified, missing) = match std::fs::metadata(&v.file) {
            Ok(m) => (
                human_size(m.len()),
                m.modified().map(format_local_time).unwrap_or_else(|_| "-".to_string()),
                false,
            ),
            Err(_) => ("-".to_string(), "-".to_string(), true),
        };
        let status = if is_mounted(&v.mountpoint, mounts) {
            "mounted"
        } else if missing {
            "file missing"
        } else {
            "-"
        };
        let mut row = vec![
            v.alias.clone(),
            config::abbreviate_home(&v.mountpoint),
            config::abbreviate_home(&v.file),
            size,
            modified,
            status.to_string(),
        ];
        if numbered {
            row.insert(0, format!("{})", i + 1));
        }
        rows.push(row);
    }
    print_table(&header, &rows);
}

fn print_table(header: &[String], rows: &[Vec<String>]) {
    let mut widths = vec![0usize; header.len()];
    for row in std::iter::once(header).chain(rows.iter().map(Vec::as_slice)) {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    for row in std::iter::once(header).chain(rows.iter().map(Vec::as_slice)) {
        let cells: Vec<String> = row.iter().enumerate().map(|(i, c)| format!("{c:<w$}", w = widths[i])).collect();
        println!("{}", cells.join("  ").trim_end());
    }
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

// Local time via libc rather than pulling in a date crate for one column.
fn format_local_time(t: std::time::SystemTime) -> String {
    strftime_local(t, c"%Y-%m-%d %H:%M")
}

fn strftime_local(t: std::time::SystemTime, fmt: &std::ffi::CStr) -> String {
    let secs = t
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as libc::time_t)
        .unwrap_or(0);
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: localtime_r only writes into the `tm` we hand it, and both
    // pointers are to live locals.
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return "-".to_string();
    }
    let mut buf = [0 as libc::c_char; 32];
    // SAFETY: strftime writes at most `buf.len()` bytes into `buf` and
    // reads only the NUL-terminated format and the initialized `tm`.
    let n = unsafe { libc::strftime(buf.as_mut_ptr(), buf.len(), fmt.as_ptr(), &tm) };
    let bytes: Vec<u8> = buf[..n].iter().map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Registers (or re-registers) a vault. The container has to exist already:
/// that's what makes a typo in its path fail right here instead of at the
/// next `coffer mount`. The mountpoint needn't - mount creates it.
fn cmd_add(cfg: &mut Config, mut vault: Vault) -> Result<()> {
    config::validate_alias(&vault.alias)?;
    if !vault.file.is_file() {
        bail!("{}: no such file", vault.file.display());
    }
    // Stored absolute (but with symlinks left alone, so a link that gets
    // re-pointed later still works), since the registry is used from any
    // working directory.
    vault.file = std::path::absolute(&vault.file)?;
    vault.mountpoint = std::path::absolute(&vault.mountpoint)?;
    if let Some(pw) = &vault.password_file {
        vault.password_file = Some(std::path::absolute(pw)?);
    }
    if let Some(key) = &vault.keyfile {
        if !key.is_file() {
            bail!("keyfile {}: no such file", key.display());
        }
        vault.keyfile = Some(std::path::absolute(key)?);
    }
    if let Some(log) = &vault.log_file {
        vault.log_file = Some(std::path::absolute(log)?);
    }
    // Same validation the flags get at mount time, so a bad value fails
    // once here rather than at every later mount.
    if let Some(d) = &vault.idle_timeout {
        parse_duration(d).context("--idle-timeout")?;
    }
    if let Some(d) = &vault.compact_on_idle {
        parse_duration(d).context("--compact-on-idle")?;
    }
    let replaced = cfg.upsert(&vault);
    cfg.save()?;
    println!(
        "coffer: {} '{}' in {}: {} at {}",
        if replaced { "updated" } else { "registered" },
        vault.alias,
        config::abbreviate_home(&cfg.path),
        config::abbreviate_home(&vault.file),
        config::abbreviate_home(&vault.mountpoint)
    );
    Ok(())
}

fn cmd_remove(cfg: &mut Config, alias: &str) -> Result<()> {
    // Looked up leniently: a section too broken to parse is exactly the
    // kind of entry someone would want to remove.
    let file = cfg.get(alias).ok().flatten().map(|v| v.file);
    if !cfg.remove(alias) {
        bail!("no registered vault named '{alias}' (see `coffer list`)");
    }
    cfg.save()?;
    match file {
        Some(file) => println!(
            "coffer: removed '{alias}' from {} ({} itself is untouched)",
            config::abbreviate_home(&cfg.path),
            config::abbreviate_home(&file)
        ),
        None => println!("coffer: removed '{alias}' from {}", config::abbreviate_home(&cfg.path)),
    }
    Ok(())
}

fn cmd_list(cfg: &Config) -> Result<()> {
    let vaults = cfg.vaults()?;
    if vaults.is_empty() {
        println!("coffer: no vaults registered in {}", config::abbreviate_home(&cfg.path));
        println!("Register one with:\n    coffer add <alias> <file> <mountpoint>\nor while mounting:\n    coffer mount <file> <mountpoint> --save <alias>");
        return Ok(());
    }
    print_vault_table(&vaults, &coffer_mounts(), false);
    Ok(())
}

fn cmd_check(
    file: &Path,
    password_file: Option<&Path>,
    password_command: Option<&str>,
    keyfile: Option<&Path>,
) -> Result<()> {
    let secret = read_secret(password_file, password_command, keyfile, false)?;
    let candidates = db::unlock(file, None, &secret)?;
    let (con, _) = db::open_container(file, &candidates, true)?;

    // SQLCipher's own "PRAGMA cipher_integrity_check" has a confirmed upstream bug
    // (32-bit offset overflow in sqlcipher_codec_ctx_integrity_check, src/crypto.c -
    // https://github.com/sqlcipher/sqlcipher/issues/604): it misreports every page
    // from 4GB onward (page (4*1024^3)/page_size + 1) as HMAC-failed, even though
    // those pages decrypt and verify correctly through the normal read path.
    // Reproduced independently across two SQLCipher builds (Ubuntu's
    // libsqlcipher-dev and a from-source build), so it isn't specific to this
    // project. Fixed upstream in SQLCipher 4.17.0; still present as of writing in
    // the 4.14.0 vendored by libsqlite3-sys (this project's
    // bundled-sqlcipher-vendored-openssl dependency), so this workaround stays
    // needed for now. "PRAGMA integrity_check" below is authoritative: it actually
    // walks and decrypts every page to verify the B-tree structure, so if it
    // passes, the data is genuinely intact.
    let page_size = db::page_size(&con)?;
    let boundary_page: u64 = (4 * 1024 * 1024 * 1024) / page_size;

    println!("Running SQLCipher page-level HMAC integrity check...");
    let mut stmt = con.prepare("PRAGMA cipher_integrity_check")?;
    let raw_problems: Vec<String> = stmt.query_map([], |r| r.get::<_, String>(0))?.filter_map(|r| r.ok()).collect();
    let mut real_problems = Vec::new();
    let mut known_limitation = 0u64;
    for msg in &raw_problems {
        let page = msg.split_whitespace().last().and_then(|t| t.parse::<u64>().ok());
        match page {
            Some(p) if p > boundary_page => known_limitation += 1,
            _ => real_problems.push(msg.clone()),
        }
    }
    if !real_problems.is_empty() {
        for p in &real_problems {
            println!("  CORRUPT PAGE: {p}");
        }
    } else if known_limitation > 0 {
        println!(
            "  OK: no corrupt pages within the first 4GB ({known_limitation} page(s) past the \
             4GB mark misreported by a known SQLCipher bug - see note below)."
        );
    } else {
        println!("  OK: no corrupt pages detected.");
    }

    println!("Running SQLite structural integrity check (authoritative for containers >4GB)...");
    let lines: Vec<String> = match con
        .prepare("PRAGMA integrity_check")
        .and_then(|mut s| s.query_map([], |r| r.get::<_, String>(0))?.collect())
    {
        Ok(lines) => lines,
        Err(e) => vec![format!("error: {e}")],
    };
    for line in &lines {
        println!("  {line}");
    }
    let structurally_ok = lines == ["ok"];

    // Neither check above can see a logical inconsistency: both answer for
    // pages and B-trees, not for what the rows mean. Since names live in
    // their own table (container format 2), two things can in principle go
    // wrong without a single corrupt page - a name pointing at an inode
    // that is not there, and an inode no name points at, whose data blocks
    // then occupy space nothing can reach. Neither should ever happen,
    // which is exactly why it is worth saying so out loud.
    let mut logically_ok = true;
    if db::schema_version(&con).as_deref() == Some(db::SCHEMA_VERSION) {
        println!("Checking that every name resolves and every file is reachable...");
        match db::find_inconsistencies(&con) {
            Ok((0, 0)) => println!("  OK: no dangling names, no unreachable files."),
            Ok((dangling, unreachable)) => {
                logically_ok = false;
                if dangling != 0 {
                    println!("  {dangling} name(s) point at an inode that does not exist");
                }
                if unreachable != 0 {
                    println!("  {unreachable} file(s) have no name and cannot be reached");
                }
            }
            Err(e) => {
                logically_ok = false;
                println!("  error: {e}");
            }
        }
    }

    if known_limitation > 0 && structurally_ok {
        println!(
            "\nNote: {known_limitation} page(s) past the 4GB mark were misreported as corrupt \
             by cipher_integrity_check due to an upstream SQLCipher bug unrelated to this \
             project. The structural check above actually decrypts and verifies every page and \
             passed cleanly, so your data is intact."
        );
    }

    if !real_problems.is_empty() || !structurally_ok || !logically_ok {
        std::process::exit(1);
    }
    Ok(())
}

fn cmd_backup(
    file: &Path,
    dest: &Path,
    password_file: Option<&Path>,
    password_command: Option<&str>,
    keyfile: Option<&Path>,
) -> Result<()> {
    let secret = read_secret(password_file, password_command, keyfile, false)?;
    let mut bar = progress::Bar::new();
    // A mount with exclusive locking (see db::open_db_for_mount) lets no
    // other connection in, so it makes the copy itself.
    let abs_file = file.canonicalize().with_context(|| file.display().to_string())?;
    let abs_dest = std::path::absolute(dest)?;
    let candidates = db::unlock(&abs_file, None, &secret)?;
    // The daemon checks the key it is sent, so the candidates are offered
    // one after the other - this process cannot open the container to
    // find out which one fits.
    let mut through_mount = None;
    for key in candidates.iter() {
        match ipc::request_backup(&abs_file, &abs_dest, key, &mut |done, total| bar.update(done, total)) {
            None => break,
            Some(Err(e)) if e.to_string() == "wrong password" => through_mount = Some(Err(e)),
            Some(result) => {
                through_mount = Some(result);
                break;
            }
        }
    }
    if let Some(result) = through_mount {
        result.context("backup through the running mount")?;
        bar.finish();
        println!("coffer: consistent backup written to {} (by the running mount)", dest.display());
        return Ok(());
    }
    let (con, key) = db::open_container(file, &candidates, true)?;
    copy_database(&con, dest, key, &mut bar)?;
    bar.finish();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600))?;
    }
    println!("coffer: consistent backup written to {}", dest.display());
    Ok(())
}

/// Copies everything `src` holds into a new database file at `dest`,
/// keyed with `key`, through SQLite's online backup. For an Argon2id key
/// the literal carries the salt, so the copy starts with the salt its key
/// was derived from.
///
/// The copy runs in steps so there is progress to show, inside one read
/// transaction so it stays a single snapshot: a step that had to start
/// its own would see what a mount with normal locking wrote in between,
/// and SQLite would start the copy over from the first page.
fn copy_database(src: &rusqlite::Connection, dest: &Path, key: &str, bar: &mut progress::Bar) -> Result<()> {
    use rusqlite::backup::StepResult;
    let mut dest_con = rusqlite::Connection::open(dest)?;
    dest_con.execute_batch(&db::pragma_key_sql("key", key))?;
    src.execute_batch("BEGIN")?;
    let page_size = db::page_size(src)?;
    src.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
    let backup = rusqlite::backup::Backup::new(src, &mut dest_con)?;
    loop {
        let step = backup.step(ipc::PAGES_PER_STEP)?;
        let p = backup.progress();
        let total = p.pagecount.max(0) as u64;
        let done = total - (p.remaining.max(0) as u64).min(total);
        bar.update(done * page_size, total * page_size);
        match step {
            StepResult::Done => break,
            StepResult::More => {}
            // Busy/Locked: retry shortly, as run_to_completion would.
            _ => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
    drop(backup);
    src.execute_batch("COMMIT")?;
    Ok(())
}

/// What `passwd` is to do about the keyfile.
enum KeyfileChange<'a> {
    /// Whatever the container needs now, it keeps needing.
    Keep,
    /// From now on this one (generated if it does not exist).
    Set(&'a Path),
    /// From now on none: the password alone opens the container.
    Remove,
}

fn cmd_passwd(
    file: &Path,
    password_file: Option<&Path>,
    password_command: Option<&str>,
    new_password_file: Option<&Path>,
    keyfile: Option<&Path>,
    change: KeyfileChange,
) -> Result<()> {
    if let KeyfileChange::Set(path) = change {
        refuse_container_as_keyfile(path, file)?;
    }
    let lock = db::lock_exclusive(file)?;
    let old_keyfile = keyfile.map(load_keyfile).transpose()?;
    if password_file.is_none() {
        println!("Current password:");
    }
    let old = with_keyfile(read_password_source(password_file, password_command, false)?, old_keyfile.as_ref());
    let candidates = db::unlock(file, Some(&lock), &old)?;
    let (con, key) = db::open_container(file, &candidates, false)?;
    if new_password_file.is_none() {
        println!("New password:");
    }
    let new = read_password_source(new_password_file, None, true)?;
    warn_if_weak(&new);
    let (new_keyfile, new_keyfile_path) = match change {
        KeyfileChange::Keep => (old_keyfile, keyfile),
        KeyfileChange::Set(path) => (Some(load_or_generate_keyfile(path)?), Some(path)),
        KeyfileChange::Remove => (None, None),
    };
    let new_password = new;
    let new = with_keyfile(new_password.clone(), new_keyfile.as_ref());
    // Same derivation as before, with the same salt and parameters: a
    // rekey re-encrypts every page but leaves the salt where it is.
    let new_literal = db::rekey_literal(file, Some(&lock), key, &new)?;
    con.execute_batch(&db::pragma_key_sql("rekey", &new_literal))?;
    // Believed only once the container opens the way it will from now on:
    // from the new password and the keyfile as it is on disk, through the
    // salt. If it does not, the old key goes back in while this connection
    // can still do that.
    let verified = secret_from_disk(&new_password, new_keyfile_path)
        .and_then(|secret| db::unlock(file, Some(&lock), &secret))
        .and_then(|check| db::open_container(file, &check, true).map(|(_, found)| found.kdf));
    if !matches!(verified, Ok(found) if found == key.kdf) {
        let restored = con.execute_batch(&db::pragma_key_sql("rekey", &key.rekey_form()));
        let why = match verified {
            Ok(found) => format!("it opened as {}", found.describe()),
            Err(e) => format!("{e:#}"),
        };
        match restored {
            Ok(()) => bail!("the container did not open with the new password ({why}); the old password is back in effect"),
            Err(e) => bail!(
                "the container did not open with the new password ({why}), and putting the old one back failed \
too ({e}) - try both passwords, and restore from a backup if neither opens it"
            ),
        }
    }
    println!("coffer: password changed.");
    if key.kdf == db::Kdf::Pbkdf2 {
        println!("coffer: note: this container still derives its key with PBKDF2 - `coffer upgrade` moves it to Argon2id");
    }
    let registry_note = "if the container is registered, adjust `keyfile` in the registry to match (coffer add)";
    match change {
        KeyfileChange::Keep => {}
        KeyfileChange::Set(path) => {
            println!("coffer: it now opens only together with the keyfile {} - {registry_note}", path.display())
        }
        KeyfileChange::Remove => println!("coffer: it no longer needs a keyfile - {registry_note}"),
    }
    Ok(())
}

fn cmd_info(
    file: &Path,
    password_file: Option<&Path>,
    password_command: Option<&str>,
    keyfile: Option<&Path>,
) -> Result<()> {
    let secret = read_secret(password_file, password_command, keyfile, false)?;
    let candidates = db::unlock(file, None, &secret)?;
    let (con, key) = db::open_container(file, &candidates, true)?;
    let files: i64 = con.query_row("SELECT COUNT(*) FROM inodes WHERE kind=1", [], |r| r.get(0))?;
    let dirs: i64 = con.query_row("SELECT COUNT(*) FROM inodes WHERE kind=0", [], |r| r.get(0))?;
    let links: i64 = con.query_row("SELECT COUNT(*) FROM inodes WHERE kind=2", [], |r| r.get(0))?;
    let used: i64 = con.query_row("SELECT COALESCE(SUM(size),0) FROM inodes", [], |r| r.get(0))?;
    let max_size = db::read_max_size(&con);
    drop(con);
    let disk_size = std::fs::metadata(file)?.len();

    println!("File:              {}", file.display());
    println!("Key derivation:    {}", key.kdf.describe());
    if key.kdf == db::Kdf::Pbkdf2 {
        println!("                   (`coffer upgrade` moves it to Argon2id, which resists guessing far better)");
    }
    println!("On-disk size:      {disk_size} bytes");
    println!("Logical data used: {used} bytes");
    if max_size > 0 {
        println!("Ceiling:           {max_size} bytes");
    } else {
        println!("Ceiling:           none (grows until host disk is full)");
    }
    println!("Directories:       {dirs}");
    println!("Files:             {files}");
    println!("Symlinks:          {links}");
    Ok(())
}

fn cmd_compact(
    file: &Path,
    password_file: Option<&Path>,
    password_command: Option<&str>,
    keyfile: Option<&Path>,
) -> Result<()> {
    let lock = db::lock_exclusive(file)?;
    db::set_temp_dir_beside(&std::path::absolute(file)?);
    let secret = read_secret(password_file, password_command, keyfile, false)?;
    let before = std::fs::metadata(file)?.len();
    let candidates = db::unlock(file, Some(&lock), &secret)?;
    let (con, _) = db::open_container(file, &candidates, false)?;
    println!(
        "coffer: compacting {} (VACUUM may need up to ~2x the current size in free disk space temporarily)...",
        file.display()
    );
    db::vacuum(&con)?;
    drop(con);
    let after = std::fs::metadata(file)?.len();
    println!(
        "coffer: {before} -> {after} bytes ({} bytes reclaimed)",
        before.saturating_sub(after)
    );
    Ok(())
}

/// What must be the same in a container and its re-keyed copy, beyond
/// both passing their integrity checks: how many inodes and data blocks
/// there are and how many bytes they hold. Only tables every container
/// format has, so a format 1 source compares against its migrated copy.
fn fingerprint(con: &rusqlite::Connection) -> Result<[i64; 4]> {
    let inodes = con.query_row("SELECT count(*), COALESCE(sum(size), 0) FROM inodes", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let data =
        con.query_row("SELECT count(*), COALESCE(sum(length(content)), 0) FROM data", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let ((inode_count, inode_bytes), (block_count, block_bytes)): ((i64, i64), (i64, i64)) = (inodes, data);
    Ok([inode_count, inode_bytes, block_count, block_bytes])
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

/// Free bytes an unprivileged process may still use in `dir`.
fn free_space(dir: &Path) -> Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes()).context("path contains a NUL byte")?;
    // SAFETY: `c_path` is a valid C string and `stat` is written by statvfs
    // before it is read.
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut stat) != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| format!("statvfs {}", dir.display()));
        }
        Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    }
}

/// Removes an unfinished `upgrade` copy unless told that it went into place.
struct UpgradeCopy {
    path: PathBuf,
    keep: bool,
}

impl Drop for UpgradeCopy {
    fn drop(&mut self) {
        if !self.keep {
            remove_with_side_files(&self.path);
        }
    }
}

// Moves a container to Argon2id key derivation. A container's salt cannot
// be changed in place, and the salt is where format 3 keeps its
// parameters - so this writes a second container and swaps the two. That
// is also the only way to do it that cannot lose anything:
//
//   1. the source is only ever read (the one exception: a write-ahead log
//      left by an unclean shutdown is folded into it first - its own
//      committed content, nothing else);
//   2. the copy is made beside it, through SQLite's online backup;
//   3. the copy is closed and opened again from the passphrase, the way
//      every later command will open it, then checked page by page
//      (integrity_check reads and HMAC-verifies every one) and compared
//      with the source;
//   4. only then does it take the container's name, in a single rename(2)
//      - there is no moment at which that name does not lead to a complete
//      container, whenever the machine loses power;
//   5. the container as it was stays beside it under another name, for
//      the user to delete.
//
// Anything going wrong before step 4 removes the copy and leaves the
// container exactly as it was.
fn cmd_upgrade(
    file: &Path,
    password_file: Option<&Path>,
    password_command: Option<&str>,
    keyfile: Option<&Path>,
    memory: Option<&str>,
) -> Result<()> {
    let target = match memory {
        Some(m) => kdf::Argon2Params::with_memory(parse_size(m).context("--kdf-memory")?)?,
        None => kdf::Argon2Params::default(),
    };
    let kept_beside = |path: &Path| {
        let mut name = path.as_os_str().to_os_string();
        name.push(".before-upgrade");
        PathBuf::from(name)
    };
    // An earlier run that died inside its last step on a filesystem
    // without hard links (see the swap below): the container was moved
    // aside and nothing took its name. Put it back before anything else.
    // Looked for where the name leads: given a symlink, the missing file
    // is the link's target, and the link itself is still there.
    let mut missing = file.to_path_buf();
    for _ in 0..40 {
        match std::fs::read_link(&missing) {
            Ok(target) => missing = missing.parent().unwrap_or(Path::new(".")).join(target),
            Err(_) => break,
        }
    }
    if std::fs::symlink_metadata(&missing).is_err() && kept_beside(&missing).is_file() {
        std::fs::rename(kept_beside(&missing), &missing)
            .with_context(|| format!("restoring {} from {}", missing.display(), kept_beside(&missing).display()))?;
        println!(
            "coffer: restored {} from {} (left by an interrupted upgrade)",
            missing.display(),
            kept_beside(&missing).display()
        );
    }
    // The real file, with every symlink resolved: renaming onto a symlink
    // would replace the link instead of the container it points at.
    let container = file.canonicalize().with_context(|| file.display().to_string())?;
    let dir = container.parent().context("the container has no parent directory")?.to_path_buf();
    let with_suffix = |suffix: &str| {
        let mut name = container.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    };
    let kept = kept_beside(&container);
    let copy_path = with_suffix(".upgrading");

    let lock = db::lock_exclusive(&container)?;
    // The other trace of a run that died inside its last step: the old
    // content already has its second name, but it is still the container
    // too - one file under two names. Only the extra name goes.
    {
        use std::os::unix::fs::MetadataExt;
        let same_file = |a: &Path, b: &Path| match (std::fs::metadata(a), std::fs::symlink_metadata(b)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => false,
        };
        if same_file(&container, &kept) {
            std::fs::remove_file(&kept).with_context(|| format!("removing {}", kept.display()))?;
        }
    }
    let secret = read_secret(password_file, password_command, keyfile, false)?;
    let candidates = db::unlock(&container, Some(&lock), &secret)?;

    let [wal, shm, _] = side_files(&container);
    let (mut source, key) = db::open_container(&container, &candidates, true)?;
    if file_len(&wal) > 0 {
        // Left by an unclean shutdown. Its content belongs to the
        // container, and a log lying beside the name the new file is about
        // to take would be replayed into it.
        drop(source);
        db::fold_in_wal(&container, key)?;
        if file_len(&wal) > 0 {
            bail!("{} still has a write-ahead log that could not be folded in; mount and unmount it once, then retry", container.display());
        }
        source = db::open_db(&container, key, true)?;
    }
    if key.kdf == db::Kdf::Argon2id(target) {
        println!("coffer: {} already uses {} - nothing to do", container.display(), key.kdf.describe());
        return Ok(());
    }
    if kept.exists() {
        bail!(
            "{} exists - that is the container as it was before an earlier upgrade. Delete it (or move it away) \
once you no longer need it, then retry",
            kept.display()
        );
    }
    // No container of that name, so anything of SQLite's still lying
    // beside the name is an orphan - and a log there would be replayed
    // into the container that is about to be kept under it.
    for orphan in side_files(&kept) {
        match std::fs::remove_file(&orphan) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", orphan.display())),
        }
    }
    let size = file_len(&container);
    let needed = size + size / 20 + (16 << 20);
    let free = free_space(&dir)?;
    if free < needed {
        bail!(
            "not enough free space in {}: the upgrade writes a second copy of the container ({size} bytes) and \
keeps the original; {free} bytes are free, {needed} are needed",
            dir.display()
        );
    }

    println!(
        "coffer: upgrading {} from {} to {}",
        container.display(),
        key.kdf.describe(),
        db::Kdf::Argon2id(target).describe()
    );
    let expected = fingerprint(&source)?;
    // The lock keeps every writer out. Should one get in all the same (a
    // lock lost on a flaky network filesystem), what it wrote would exist
    // only in the old file - so the old file has to look exactly like this
    // again right before the swap.
    let stamp = |path: &Path| std::fs::metadata(path).map(|m| (m.len(), m.modified().ok()));
    let source_stamp = stamp(&container)?;
    let new_key = db::Key::for_new_container(&secret, db::Kdf::Argon2id(target))?;

    // An earlier attempt that was interrupted: the container was not
    // touched, so what it left is safe to throw away.
    remove_with_side_files(&copy_path);
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&copy_path)
            .with_context(|| format!("creating {}", copy_path.display()))?;
    }
    let mut copy = UpgradeCopy { path: copy_path.clone(), keep: false };

    let mut bar = progress::Bar::new();
    copy_database(&source, &copy_path, &new_key, &mut bar)?;
    bar.finish();
    drop(source);

    // Opened writable once, as a mount would: brings a format 1 copy to the
    // current tables and leaves nothing in the write-ahead log.
    {
        let con = db::open_db(&copy_path, &new_key, false)?;
        con.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    }

    println!("coffer: verifying the new container (reads every page)...");
    {
        let check = db::unlock(&copy_path, None, &secret)?;
        let (con, found) = db::open_container(&copy_path, &check, true)?;
        if found.kdf != db::Kdf::Argon2id(target) {
            bail!("the copy opened as {} - nothing was changed", found.kdf.describe());
        }
        let report: Vec<String> = con
            .prepare("PRAGMA integrity_check")
            .and_then(|mut stmt| stmt.query_map([], |r| r.get::<_, String>(0))?.collect())
            .context("checking the copy")?;
        if report != ["ok"] {
            bail!("the copy failed its integrity check ({}) - nothing was changed", report.join("; "));
        }
        let (dangling, unreachable) = db::find_inconsistencies(&con)?;
        if dangling != 0 || unreachable != 0 {
            bail!("the copy is inconsistent ({dangling} dangling names, {unreachable} unreachable files) - nothing was changed");
        }
        let got = fingerprint(&con)?;
        if got != expected {
            bail!("the copy does not hold what the container holds ({got:?} instead of {expected:?}) - nothing was changed");
        }
    }

    // Nothing of SQLite's may be left beside either file: a log next to
    // the copy would be lost in the rename, one next to the container
    // would be applied to the file that takes its place.
    let [copy_wal, copy_shm, copy_journal] = side_files(&copy_path);
    if file_len(&copy_wal) > 0 || file_len(&copy_journal) > 0 {
        bail!("the copy was not closed cleanly - nothing was changed");
    }
    for leftover in [&copy_wal, &copy_shm, &copy_journal] {
        let _ = std::fs::remove_file(leftover);
    }
    {
        // Same mode and same owner as the container: run through sudo, the
        // copy would otherwise belong to root and lock its user out.
        use std::os::unix::fs::MetadataExt;
        let original = std::fs::metadata(&container)?;
        let made = std::fs::metadata(&copy_path)?;
        if (made.uid(), made.gid()) != (original.uid(), original.gid()) {
            std::os::unix::fs::chown(&copy_path, Some(original.uid()), Some(original.gid()))
                .context("giving the copy the container's owner - nothing was changed")?;
        }
        std::fs::set_permissions(&copy_path, original.permissions())?;
    }
    std::fs::File::open(&copy_path).and_then(|f| f.sync_all()).context("flushing the copy to disk")?;

    // The lock is taken afresh for the swap. Locally that changes nothing.
    // On a network filesystem the lock taken at the start may be gone by
    // now - there it is an fcntl() lock underneath, and those end when the
    // process closes any descriptor of the file, as the connections above
    // did. From here to the rename no descriptor of the container is
    // closed again. If someone else holds the container by now, this fails
    // and nothing is changed.
    drop(lock);
    let _lock = db::lock_exclusive(&container).context("the container was taken by another coffer process during the upgrade - nothing was changed")?;
    if file_len(&wal) > 0 || stamp(&container)? != source_stamp {
        bail!("{} was written to while it was being upgraded - nothing was changed", container.display());
    }
    // And the new file is locked before it gets the name, so that nothing
    // else has it while it is checked in place below.
    let _new_lock = db::lock_exclusive(&copy_path)?;

    // The container keeps its content under a second name first, so the
    // rename below replaces a name, not the data. Only where the
    // filesystem has no hard links (FAT on a USB stick) is the old file
    // moved aside instead - there the container's name is missing for an
    // instant; a failure in between moves it straight back, and a crash in
    // between is put right by the next run (see the top of this function).
    let _ = std::fs::remove_file(&wal);
    let _ = std::fs::remove_file(&shm);
    let linked = match std::fs::hard_link(&container, &kept) {
        Ok(()) => true,
        Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS | libc::EMLINK)) => false,
        Err(e) => {
            return Err(e).with_context(|| format!("keeping the container as {} failed - nothing was changed", kept.display()))
        }
    };
    if !linked {
        if std::fs::symlink_metadata(&kept).is_ok() {
            bail!("{} appeared during the upgrade - nothing was changed", kept.display());
        }
        std::fs::rename(&container, &kept).with_context(|| format!("moving the container aside to {}", kept.display()))?;
    }
    if let Err(e) = std::fs::rename(&copy_path, &container) {
        let undo = if linked { std::fs::remove_file(&kept) } else { std::fs::rename(&kept, &container) };
        return match undo {
            Ok(()) => Err(e).context("putting the new container in place failed - nothing was changed"),
            Err(undo) => Err(e).context(format!(
                "putting the new container in place failed, and so did undoing it ({undo}): your container is {}",
                kept.display()
            )),
        };
    }
    copy.keep = true;
    let _ = std::fs::File::open(&dir).and_then(|d| d.sync_all());

    // The new file under the container's own name, once more from the
    // passphrase. Informational only: this exact file passed every check
    // above, and from the rename on it may already be in use by someone
    // else - nothing is undone or deleted here, whatever this says.
    let final_check = db::unlock(&container, None, &secret)
        .and_then(|check| db::open_container(&container, &check, true).map(|(_, found)| found.kdf));
    match final_check {
        Ok(found) if found == db::Kdf::Argon2id(target) => {}
        Ok(found) => eprintln!("coffer: warning: in place, the upgraded container reports {}", found.describe()),
        Err(e) => eprintln!(
            "coffer: warning: the upgraded container was verified before it was put in place, but opening it \
there once more failed ({e:#}). The container as it was is {}.",
            kept.display()
        ),
    }

    println!("coffer: done - {} now derives its key with {}", container.display(), db::Kdf::Argon2id(target).describe());
    println!(
        "coffer: the container as it was is kept as {} ({size} bytes). It still opens with the same \
password; delete it once you are satisfied with the new one.",
        kept.display()
    );
    println!("coffer: coffer 0.2.2 and older cannot open the upgraded container; earlier backups keep their old key derivation");
    Ok(())
}

fn cmd_completions(shell: clap_complete::Shell) {
    let mut cmd = <Cli as clap::CommandFactory>::command();
    print!("{}", completions::generate(shell, &mut cmd));
}

fn main() -> Result<()> {
    // Not dumpable: no core dumps, and no ptrace by other processes of the
    // same user (root can still). Every subcommand handles the password
    // and, for mount, keeps the derived key in memory for the whole
    // session - the one thing a process running as the same user should
    // not be able to read out of us. Set before anything else, including
    // clap (a bad flag never makes this matter, but it costs nothing).
    #[cfg(target_os = "linux")]
    // SAFETY: prctl with PR_SET_DUMPABLE takes plain integers, no pointers.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0);
    }
    // The registered aliases, one per line, for the shell completions
    // (see completions.rs). Not a clap subcommand, hidden or not: the
    // generated scripts would offer it at every <Tab> after `coffer`.
    if std::env::args_os().nth(1).is_some_and(|a| a == "__complete-aliases") {
        // Runs on every <Tab>: a missing or broken config completes
        // nothing instead of printing an error into the command line.
        for vault in Config::load().and_then(|c| c.vaults()).unwrap_or_default() {
            println!("{}", vault.alias);
        }
        return Ok(());
    }
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Create { file, max_size, password_file, password_command, keyfile, kdf, kdf_memory, save, mountpoint, enforce_permissions } => {
            // Alias and config are checked up front: a bad alias or an
            // unreadable config shouldn't surface only after the container
            // has already been created.
            let kdf = kdf_from_flags(kdf, kdf_memory.as_deref())?;
            let mut cfg = match &save {
                Some(alias) => {
                    config::validate_alias(alias)?;
                    Some(Config::load()?)
                }
                None => None,
            };
            cmd_create(&file, max_size, password_file.as_deref(), password_command.as_deref(), keyfile.as_deref(), kdf)?;
            if let (Some(alias), Some(cfg)) = (save, cfg.as_mut()) {
                let mountpoint = mountpoint.expect("clap: --save requires --mountpoint");
                cmd_add(cfg, Vault {
                    alias,
                    file,
                    mountpoint,
                    idle_timeout: None,
                    compact_on_idle: None,
                    password_file: None,
                    password_command: None,
                    keyfile,
                    log_file: None,
                    read_only: false,
                    enforce_permissions,
                    locking: None,
                })?;
            }
            Ok(())
        }
        Cmd::Mount { target, mountpoint, save, foreground, idle_timeout, compact_on_idle, password_file, password_command, keyfile, read_only, log, enforce_permissions, locking } => {
            let opts = MountOpts { foreground, idle_timeout, compact_on_idle, password_file, password_command, keyfile, read_only, log, enforce_permissions, locking };
            let (file, mountpoint, opts) = plan_mount(target.as_deref(), mountpoint, opts)?;
            if let Some(alias) = save {
                let vault = Vault {
                    alias,
                    file: file.clone(),
                    mountpoint: mountpoint.clone(),
                    idle_timeout: opts.idle_timeout.clone(),
                    compact_on_idle: opts.compact_on_idle.clone(),
                    password_file: opts.password_file.clone(),
                    password_command: opts.password_command.clone(),
                    keyfile: opts.keyfile.clone(),
                    log_file: opts.log.clone(),
                    read_only: opts.read_only,
                    enforce_permissions: opts.enforce_permissions,
                    locking: opts.locking,
                };
                cmd_add(&mut Config::load()?, vault)?;
            }
            cmd_mount(&file, &mountpoint, opts)
        }
        Cmd::Umount { target } => cmd_umount(target.as_deref()),
        Cmd::Add { alias, file, mountpoint, idle_timeout, compact_on_idle, password_file, password_command, keyfile, log_file, read_only, enforce_permissions, locking } => {
            let vault = Vault { alias, file, mountpoint, idle_timeout, compact_on_idle, password_file, password_command, keyfile, log_file, read_only, enforce_permissions, locking };
            cmd_add(&mut Config::load()?, vault)
        }
        Cmd::Remove { alias } => cmd_remove(&mut Config::load()?, &alias),
        Cmd::List => cmd_list(&Config::load()?),
        Cmd::Check { file, password_file, password_command, keyfile } => {
            let keyfile = resolve_keyfile(&file, keyfile)?;
            cmd_check(&resolve_container(&file)?, password_file.as_deref(), password_command.as_deref(), keyfile.as_deref())
        }
        Cmd::Backup { file, dest, password_file, password_command, keyfile } => {
            let keyfile = resolve_keyfile(&file, keyfile)?;
            cmd_backup(
                &resolve_container(&file)?,
                &dest,
                password_file.as_deref(),
                password_command.as_deref(),
                keyfile.as_deref(),
            )
        }
        Cmd::Passwd { file, password_file, password_command, new_password_file, keyfile, new_keyfile, remove_keyfile } => {
            let keyfile = resolve_keyfile(&file, keyfile)?;
            let change = match (&new_keyfile, remove_keyfile) {
                (Some(path), _) => KeyfileChange::Set(path),
                (None, true) => KeyfileChange::Remove,
                (None, false) => KeyfileChange::Keep,
            };
            cmd_passwd(
                &resolve_container(&file)?,
                password_file.as_deref(),
                password_command.as_deref(),
                new_password_file.as_deref(),
                keyfile.as_deref(),
                change,
            )
        }
        Cmd::Info { file, password_file, password_command, keyfile } => {
            let keyfile = resolve_keyfile(&file, keyfile)?;
            cmd_info(&resolve_container(&file)?, password_file.as_deref(), password_command.as_deref(), keyfile.as_deref())
        }
        Cmd::Compact { file, password_file, password_command, keyfile } => {
            let keyfile = resolve_keyfile(&file, keyfile)?;
            cmd_compact(&resolve_container(&file)?, password_file.as_deref(), password_command.as_deref(), keyfile.as_deref())
        }
        Cmd::Upgrade { file, password_file, password_command, keyfile, kdf_memory } => {
            let keyfile = resolve_keyfile(&file, keyfile)?;
            cmd_upgrade(
                &resolve_container(&file)?,
                password_file.as_deref(),
                password_command.as_deref(),
                keyfile.as_deref(),
                kdf_memory.as_deref(),
            )
        }
        Cmd::Completions { shell } => {
            cmd_completions(shell);
            Ok(())
        }
    }
}
