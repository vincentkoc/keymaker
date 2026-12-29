//! Opt-in cache for enrolled 1Password API keys. Storage is OS-specific.
use crate::{config::CacheConfig, error::KeymakerError, policy::SecretRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const RETRY_DELAY: u64 = 60;
#[cfg(target_os = "macos")]
const MAX_RECORD: usize = 4096;

#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Entry {
    binding: String,
    fetched_at: u64,
    retry_at: u64,
    value: String,
}

#[derive(Serialize)]
pub struct CacheStatus {
    pub cached: bool,
    pub fetched_at_unix: Option<u64>,
    pub refresh_at_unix: Option<u64>,
    pub expires_at_unix: Option<u64>,
}

trait Storage {
    fn read(&self) -> Result<Option<Entry>, KeymakerError>;
    fn write(&self, entry: &Entry) -> Result<(), KeymakerError>;
    fn clear(&self) -> Result<(), KeymakerError>;
}

fn invalid_cache() -> KeymakerError {
    KeymakerError::Refusal("invalid API credential cache entry; clear it and retry".into())
}

fn now() -> Result<u64, KeymakerError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| invalid_cache())
}

fn binding(reference: &SecretRef, token: &str) -> String {
    let mut hash = Sha256::new();
    for field in [reference.raw.as_bytes(), token.as_bytes()] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field);
    }
    hex::encode(hash.finalize())
}

fn age(entry: &Entry, now: u64) -> Option<u64> {
    if entry.value.is_empty() || entry.fetched_at == 0 {
        return None;
    }
    now.checked_sub(entry.fetched_at)
}

fn cooldown_active(entry: &Entry, now: u64) -> bool {
    entry.retry_at > now && entry.retry_at - now <= RETRY_DELAY
}

/// Policy shared with the Lean model and fixture cases.
pub fn may_serve(
    binding_matches: bool,
    age: u64,
    refresh: u64,
    max: u64,
    rate_limited: bool,
) -> bool {
    binding_matches && age < max && (age < refresh || rate_limited)
}

fn resolve_entry(
    store: &dyn Storage,
    expected: String,
    refresh: u64,
    max: u64,
    now: u64,
    current_time: impl FnOnce() -> Result<u64, KeymakerError>,
    fetch: impl FnOnce() -> Result<Zeroizing<String>, KeymakerError>,
) -> Result<Zeroizing<String>, KeymakerError> {
    let mut entry = store.read()?;
    if entry
        .as_ref()
        .is_some_and(|entry| entry.binding != expected)
    {
        store.clear()?;
        entry = None;
    }
    if let Some(record) = entry.as_mut() {
        if !record.value.is_empty() && age(record, now).is_none_or(|age| age >= max) {
            if cooldown_active(record, now) {
                record.value.zeroize();
                record.fetched_at = 0;
                store.write(record)?;
                return Err(KeymakerError::RateLimited);
            }
            store.clear()?;
            entry = None;
        }
    }

    if let Some(entry) = &entry {
        if age(entry, now).is_some_and(|age| may_serve(true, age, refresh, max, false)) {
            return Ok(Zeroizing::new(entry.value.clone()));
        }
        if cooldown_active(entry, now) {
            return if entry.value.is_empty() {
                Err(KeymakerError::RateLimited)
            } else {
                Ok(Zeroizing::new(entry.value.clone()))
            };
        }
    }

    match fetch() {
        Ok(value) if !value.is_empty() && value.len() <= 2048 && !value.contains('\0') => {
            store.write(&Entry {
                binding: expected,
                fetched_at: current_time()?,
                retry_at: 0,
                value: value.as_str().into(),
            })?;
            Ok(value)
        }
        Err(KeymakerError::RateLimited) => {
            let now = current_time()?;
            let mut entry = entry.unwrap_or_else(|| Entry {
                binding: expected,
                fetched_at: 0,
                retry_at: 0,
                value: String::new(),
            });
            if age(&entry, now).is_none_or(|age| !may_serve(true, age, refresh, max, true)) {
                entry.fetched_at = 0;
                entry.value.zeroize();
            }
            entry.retry_at = now.saturating_add(RETRY_DELAY);
            store.write(&entry)?;
            if entry.value.is_empty() {
                Err(KeymakerError::RateLimited)
            } else {
                Ok(Zeroizing::new(entry.value.clone()))
            }
        }
        other => {
            if entry.is_some() {
                store.clear()?;
            }
            other.and_then(|_| Err(invalid_cache()))
        }
    }
}

pub fn resolve(
    root: &Path,
    config: &CacheConfig,
    profile: &str,
    key: &str,
    reference: &SecretRef,
    token: &str,
    fetch: impl FnOnce() -> Result<Zeroizing<String>, KeymakerError>,
) -> Result<Zeroizing<String>, KeymakerError> {
    let (refresh, max) = config.lifetimes()?;
    let store = platform::open(root, config, profile, key)?;
    resolve_entry(
        &store,
        binding(reference, token),
        refresh,
        max,
        now()?,
        now,
        fetch,
    )
}

pub fn status(
    root: &Path,
    config: &CacheConfig,
    profile: &str,
    key: &str,
) -> Result<CacheStatus, KeymakerError> {
    let (refresh, max) = config.lifetimes()?;
    let entry = platform::open(root, config, profile, key)?.read()?;
    let time = now()?;
    let fetched = entry
        .as_ref()
        .filter(|entry| age(entry, time).is_some_and(|age| age < max))
        .map(|entry| entry.fetched_at);
    Ok(CacheStatus {
        cached: fetched.is_some(),
        fetched_at_unix: fetched,
        refresh_at_unix: fetched.map(|time| time.saturating_add(refresh)),
        expires_at_unix: fetched.map(|time| time.saturating_add(max)),
    })
}

pub fn clear(
    root: &Path,
    config: &CacheConfig,
    profile: &str,
    key: &str,
) -> Result<(), KeymakerError> {
    platform::open(root, config, profile, key)?.clear()
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{invalid_cache, CacheConfig, Entry, KeymakerError, Storage, MAX_RECORD};
    use crate::fs_guard::{ensure_private_dir, open_private_file};
    use security_framework::base::Error;
    use security_framework::os::macos::keychain::SecKeychain;
    use security_framework_sys::keychain::SecKeychainSetUserInteractionAllowed;
    use sha2::{Digest, Sha256};
    use std::fs::{File, OpenOptions, TryLockError};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;
    use std::time::{Duration, Instant};
    use zeroize::Zeroizing;

    const SERVICE: &str = "keymaker.cache";
    const NOT_FOUND: i32 = -25300;

    pub struct Keychain {
        selected: SecKeychain,
        account: String,
        _lock: File,
    }

    fn os_error(error: Error) -> KeymakerError {
        KeymakerError::Refusal(format!(
            "API cache Keychain access failed (OSStatus {}); check the selected store and enrollment",
            error.code()
        ))
    }

    pub fn open(
        root: &Path,
        config: &CacheConfig,
        profile: &str,
        key: &str,
    ) -> Result<Keychain, KeymakerError> {
        ensure_private_dir(root, false)?;
        let canonical = root.canonicalize()?;
        let scope = hex::encode(Sha256::digest(canonical.as_os_str().as_encoded_bytes()));
        let account = format!("{profile}/{key}@{scope}");
        let directory = canonical.join("cache-locks");
        ensure_private_dir(&directory, true)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(directory.join(hex::encode(Sha256::digest(account.as_bytes()))))?;
        let meta = lock.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || meta.mode() & 0o077 != 0
            || meta.uid() != unsafe { libc::geteuid() }
        {
            return Err(invalid_cache());
        }
        let deadline = Instant::now() + Duration::from_secs(50);
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(KeymakerError::Refusal(
                        "API cache refresh already in progress".into(),
                    ));
                }
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
        }
        let code = unsafe { SecKeychainSetUserInteractionAllowed(0) };
        if code != 0 {
            return Err(os_error(Error::from_code(code)));
        }
        let selected = match &config.keychain_path {
            Some(path) => {
                open_private_file(path)?;
                SecKeychain::open(path)
            }
            None => SecKeychain::default(),
        }
        .map_err(os_error)?;
        Ok(Keychain {
            selected,
            account,
            _lock: lock,
        })
    }

    impl Storage for Keychain {
        fn read(&self) -> Result<Option<Entry>, KeymakerError> {
            match self.selected.find_generic_password(SERVICE, &self.account) {
                Ok((bytes, _)) if bytes.len() <= MAX_RECORD => serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(|_| invalid_cache()),
                Ok(_) => Err(invalid_cache()),
                Err(error) if error.code() == NOT_FOUND => Ok(None),
                Err(error) => Err(os_error(error)),
            }
        }

        fn write(&self, entry: &Entry) -> Result<(), KeymakerError> {
            let bytes = Zeroizing::new(serde_json::to_vec(entry).map_err(|_| invalid_cache())?);
            if bytes.len() > MAX_RECORD {
                return Err(invalid_cache());
            }
            match self.selected.find_generic_password(SERVICE, &self.account) {
                Ok((_, mut item)) => item.set_password(&bytes).map_err(os_error),
                Err(error) if error.code() == NOT_FOUND => self
                    .selected
                    .add_generic_password(SERVICE, &self.account, &bytes)
                    .map(|_| ())
                    .map_err(os_error),
                Err(error) => Err(os_error(error)),
            }
        }

        fn clear(&self) -> Result<(), KeymakerError> {
            match self.selected.find_generic_password(SERVICE, &self.account) {
                Ok((_, item)) => item.delete(),
                Err(error) if error.code() == NOT_FOUND => return Ok(()),
                Err(error) => return Err(os_error(error)),
            }
            match self.selected.find_generic_password(SERVICE, &self.account) {
                Err(error) if error.code() == NOT_FOUND => Ok(()),
                Err(error) => Err(os_error(error)),
                Ok(_) => Err(KeymakerError::Refusal(
                    "API cache entry could not be deleted".into(),
                )),
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod platform {
    use super::{CacheConfig, Entry, KeymakerError, Path, Storage};

    pub enum Unsupported {}

    pub fn open(_: &Path, _: &CacheConfig, _: &str, _: &str) -> Result<Unsupported, KeymakerError> {
        Err(KeymakerError::Refusal(
            "OS-backed API caching is unavailable on this platform".into(),
        ))
    }

    impl Storage for Unsupported {
        fn read(&self) -> Result<Option<Entry>, KeymakerError> {
            match *self {}
        }
        fn write(&self, _: &Entry) -> Result<(), KeymakerError> {
            match *self {}
        }
        fn clear(&self) -> Result<(), KeymakerError> {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    struct Fixture(RefCell<Option<Vec<u8>>>);

    impl Storage for Fixture {
        fn read(&self) -> Result<Option<Entry>, KeymakerError> {
            Ok(self
                .0
                .borrow()
                .as_deref()
                .map(|bytes| serde_json::from_slice(bytes).unwrap()))
        }
        fn write(&self, entry: &Entry) -> Result<(), KeymakerError> {
            self.0.replace(Some(serde_json::to_vec(entry).unwrap()));
            Ok(())
        }
        fn clear(&self) -> Result<(), KeymakerError> {
            self.0.replace(None);
            Ok(())
        }
    }

    #[test]
    fn successful_refresh_renews_both_clocks() {
        let storage = Fixture(RefCell::new(None));
        let calls = Cell::new(0);
        let run = |time| {
            resolve_entry(
                &storage,
                "one".into(),
                100,
                200,
                time,
                || Ok(time),
                || {
                    calls.set(calls.get() + 1);
                    Ok(Zeroizing::new(format!("synthetic-{}", calls.get())))
                },
            )
            .unwrap()
        };
        assert_eq!(run(100).as_str(), "synthetic-1");
        assert_eq!(run(199).as_str(), "synthetic-1");
        assert_eq!(run(200).as_str(), "synthetic-2");
        assert_eq!(run(299).as_str(), "synthetic-2");
        assert_eq!(storage.read().unwrap().unwrap().fetched_at, 200);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn rate_limit_sets_cooldown_and_never_extends_hard_expiry() {
        let storage = Fixture(RefCell::new(None));
        let normal = || Ok(Zeroizing::new("synthetic".into()));
        let limited = || Err(KeymakerError::RateLimited);
        resolve_entry(&storage, "one".into(), 100, 200, 100, || Ok(100), normal).unwrap();
        let run = |time, fetch: fn() -> Result<Zeroizing<String>, KeymakerError>| {
            resolve_entry(&storage, "one".into(), 100, 200, time, || Ok(time), fetch)
        };
        assert_eq!(run(200, limited).unwrap().as_str(), "synthetic");
        assert_eq!(
            run(201, || panic!("cooldown must coalesce retries"))
                .unwrap()
                .as_str(),
            "synthetic"
        );
        assert_eq!(storage.read().unwrap().unwrap().fetched_at, 100);
        assert!(matches!(run(300, limited), Err(KeymakerError::RateLimited)));
        assert!(matches!(
            run(301, || panic!("cold cooldown must suppress another read")),
            Err(KeymakerError::RateLimited)
        ));
        assert!(storage.read().unwrap().unwrap().value.is_empty());
    }

    #[test]
    fn hard_expiry_preserves_cooldown_without_preserving_the_key() {
        let storage = Fixture(RefCell::new(None));
        resolve_entry(
            &storage,
            "one".into(),
            100,
            200,
            100,
            || Ok(100),
            || Ok(Zeroizing::new("synthetic".into())),
        )
        .unwrap();
        resolve_entry(
            &storage,
            "one".into(),
            100,
            200,
            299,
            || Ok(299),
            || Err(KeymakerError::RateLimited),
        )
        .unwrap();
        let expired = resolve_entry(
            &storage,
            "one".into(),
            100,
            200,
            300,
            || Ok(300),
            || panic!("the existing cooldown must suppress another fetch"),
        );
        assert!(matches!(expired, Err(KeymakerError::RateLimited)));
        let tombstone = storage.read().unwrap().unwrap();
        assert!(tombstone.value.is_empty());
        assert_eq!(tombstone.retry_at, 359);
    }

    #[test]
    fn changed_binding_and_permanent_errors_discard_entries() {
        let storage = Fixture(RefCell::new(None));
        let normal = || Ok(Zeroizing::new("synthetic".into()));
        let denied = || Err(KeymakerError::Backend("permission denied".into()));
        resolve_entry(&storage, "one".into(), 100, 200, 100, || Ok(100), normal).unwrap();
        assert!(resolve_entry(&storage, "two".into(), 100, 200, 101, || Ok(101), denied).is_err());
        assert!(storage.read().unwrap().is_none());
        resolve_entry(&storage, "two".into(), 100, 200, 102, || Ok(102), normal).unwrap();
        assert!(resolve_entry(&storage, "two".into(), 100, 200, 202, || Ok(202), denied).is_err());
        assert!(storage.read().unwrap().is_none());
    }
}
