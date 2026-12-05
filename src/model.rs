//! Plain data carried from the scanners into the store, and back out for the UI.

use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Chromium,
    Firefox,
}

impl Family {
    pub fn as_str(self) -> &'static str {
        match self {
            Family::Chromium => "chromium",
            Family::Firefox => "firefox",
        }
    }
}

/// One browser profile directory on disk.
#[derive(Debug, Clone)]
pub struct Profile {
    pub browser: String,
    pub family: Family,
    /// Stable identity across runs: `"Chrome/Profile 3"`.
    pub key: String,
    /// Human name the browser shows for the profile, when it records one.
    pub display_name: Option<String>,
    pub path: PathBuf,
}

/// A history row, kept per URL. Aggregation to domain level happens in the store.
#[derive(Debug, Clone)]
pub struct HistoryRow {
    pub url: String,
    pub host: String,
    pub title: Option<String>,
    pub visit_count: i64,
    pub last_visit: Option<i64>,
    pub first_visit: Option<i64>,
}

/// Cookie metadata. Values are deliberately not read.
#[derive(Debug, Clone)]
pub struct CookieRow {
    pub host: String,
    pub name: String,
    pub path: Option<String>,
    pub is_secure: bool,
    pub is_httponly: bool,
    pub samesite: String,
    pub is_persistent: bool,
    pub expires_at: Option<i64>,
    /// Chromium's partition key, when the cookie is partitioned (CHIPS).
    pub partition_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageKind {
    LocalStorage,
    SessionStorage,
    IndexedDb,
    ServiceWorker,
    CacheStorage,
    ExtensionStorage,
}

impl StorageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            StorageKind::LocalStorage => "local_storage",
            StorageKind::SessionStorage => "session_storage",
            StorageKind::IndexedDb => "indexeddb",
            StorageKind::ServiceWorker => "service_worker",
            StorageKind::CacheStorage => "cache_storage",
            StorageKind::ExtensionStorage => "extension_storage",
        }
    }

}

#[derive(Debug, Clone)]
pub struct StorageRow {
    pub origin: String,
    pub host: String,
    pub kind: StorageKind,
    pub size_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct ExtensionRow {
    pub ext_id: String,
    pub name: String,
    pub version: String,
    pub enabled: Option<bool>,
    pub permissions: Vec<String>,
    pub host_permissions: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryRow {
    pub area: String,
    pub key_path: String,
    pub value_name: String,
    pub value_data: Option<String>,
    pub meaning: String,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Attention,
    Info,
    NotSet,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Ok => "ok",
            Verdict::Attention => "attention",
            Verdict::Info => "info",
            Verdict::NotSet => "not_set",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }

}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub detail: String,
    /// What the finding is about: a domain, an extension, a profile.
    pub subject: Option<String>,
    pub count: i64,
    /// What the reader can do about it, in their own browser or in Windows.
    pub action: String,
    /// A fix the tool can carry out itself, as JSON, when there is one it can
    /// do safely. `None` means the advice stands on its own.
    pub fix: Option<String>,
}

/// How many items a local store holds. Counts only — the tool never reads the
/// stored passwords, card numbers or form values themselves.
#[derive(Debug, Clone)]
pub struct DataStoreCount {
    /// Stable key: `saved_passwords`, `saved_cards`, `autofill_entries`, …
    pub store: String,
    pub item_count: i64,
    pub note: String,
}

/// Everything one profile yielded, plus whatever went wrong reading it.
#[derive(Debug, Default)]
pub struct ProfileScan {
    pub history: Vec<HistoryRow>,
    pub cookies: Vec<CookieRow>,
    pub storage: Vec<StorageRow>,
    pub extensions: Vec<ExtensionRow>,
    pub data_stores: Vec<DataStoreCount>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone)]
pub struct Warning {
    pub profile: String,
    pub source: String,
    pub message: String,
}
