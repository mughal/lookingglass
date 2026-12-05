//! Site storage inventory: which origins keep data on disk, of what kind, how big.
//!
//! This is the strongest signal for persistent tracking, because Local Storage,
//! IndexedDB and Service Workers survive the cookie clearing most people do.
//! Only keys, origins and sizes are measured — stored values are never recorded.

use anyhow::{Context, Result};
use rusty_leveldb::LdbIterator;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::model::{Family, Profile, StorageKind, StorageRow};
use crate::util::{dir_size, Snapshot};

pub fn scan(p: &Profile) -> Result<Vec<StorageRow>> {
    match p.family {
        Family::Chromium => Ok(chromium(p)),
        Family::Firefox => Ok(firefox(p)),
    }
}

// ---------------------------------------------------------------- Chromium

fn chromium(p: &Profile) -> Vec<StorageRow> {
    let mut out = Vec::new();

    // Local Storage: one shared LevelDB for every origin.
    let ls = p.path.join("Local Storage").join("leveldb");
    if ls.is_dir() {
        match local_storage_leveldb(&ls) {
            Ok(rows) => out.extend(rows),
            // If the LevelDB cannot be opened (version drift, partial write),
            // fall back to naming the origins without sizing them.
            Err(_) => out.extend(origins_by_scan(&ls, StorageKind::LocalStorage)),
        }
    }

    let ss = p.path.join("Session Storage");
    if ss.is_dir() {
        match session_storage_origins(&ss) {
            Ok(rows) => out.extend(rows),
            Err(_) => out.extend(origins_by_scan(&ss, StorageKind::SessionStorage)),
        }
    }

    // IndexedDB: one directory per origin, so sizes are exact.
    let idb = p.path.join("IndexedDB");
    if idb.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&idb) {
            for e in entries.filter_map(|e| e.ok()) {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.contains(".indexeddb") {
                    continue;
                }
                let Some(origin) = chromium_origin_dir(&name) else { continue };
                let Some(host) = host_of_origin(&origin) else { continue };
                out.push(StorageRow {
                    origin,
                    host,
                    kind: StorageKind::IndexedDb,
                    size_bytes: dir_size(&e.path()),
                });
            }
        }
    }

    // Service workers: registrations live in a shared LevelDB.
    let sw = p.path.join("Service Worker").join("Database");
    if sw.is_dir() {
        match service_worker_origins(&sw) {
            Ok(rows) => out.extend(rows),
            Err(_) => out.extend(origins_by_scan(&sw, StorageKind::ServiceWorker)),
        }
    }

    // Extension storage, grouped per extension id.
    let ext_ls = p.path.join("Local Extension Settings");
    if ext_ls.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&ext_ls) {
            for e in entries.filter_map(|e| e.ok()) {
                let id = e.file_name().to_string_lossy().to_string();
                out.push(StorageRow {
                    origin: format!("chrome-extension://{id}"),
                    host: id,
                    kind: StorageKind::ExtensionStorage,
                    size_bytes: dir_size(&e.path()),
                });
            }
        }
    }

    merge(out)
}

/// Every key/value pair in a LevelDB store, read from a copy so the running
/// browser is left alone.
fn leveldb_entries(dir: &Path) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let snap = copy_dir_to_temp(dir)?;

    let opts = rusty_leveldb::Options {
        create_if_missing: false,
        paranoid_checks: false,
        ..Default::default()
    };
    let mut db = rusty_leveldb::DB::open(&snap.1, opts)
        .with_context(|| format!("opening LevelDB at {}", dir.display()))?;

    let mut out = Vec::new();
    let mut iter = db.new_iter().context("iterating LevelDB")?;
    while iter.advance() {
        let Some((key, val)) = iter.current() else { break };
        out.push((key.to_vec(), val.to_vec()));
    }
    Ok(out)
}

/// Read a Chromium Local Storage LevelDB and total up each origin's bytes.
///
/// Keys are `META:<origin>` for the per-origin record, and `_<origin>\0<key>`
/// for each stored item. We measure key and value lengths only.
fn local_storage_leveldb(dir: &Path) -> Result<Vec<StorageRow>> {
    let mut sizes: HashMap<String, u64> = HashMap::new();

    for (key, val) in leveldb_entries(dir)? {
        let origin = if let Some(rest) = key.strip_prefix(b"META:".as_slice()) {
            String::from_utf8_lossy(rest).to_string()
        } else if let Some(rest) = key.strip_prefix(b"_".as_slice()) {
            let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end]).to_string()
        } else {
            continue;
        };
        if origin.is_empty() {
            continue;
        }
        *sizes.entry(origin).or_insert(0) += (key.len() + val.len()) as u64;
    }

    Ok(rows_from_sizes(sizes, StorageKind::LocalStorage))
}

/// Session Storage keys are `namespace-<guid>-<origin>` for the namespace index
/// and `map-<id>-<key>` for the data. Only the namespace keys name an origin, so
/// reading keys instead of scanning raw bytes avoids counting URLs that merely
/// appear inside stored values.
fn session_storage_origins(dir: &Path) -> Result<Vec<StorageRow>> {
    let mut sizes: HashMap<String, u64> = HashMap::new();

    for (key, _val) in leveldb_entries(dir)? {
        let key = String::from_utf8_lossy(&key);
        let Some(rest) = key.strip_prefix("namespace-") else {
            continue;
        };
        // The namespace GUID itself contains dashes, so split at the scheme.
        let Some(pos) = rest.find("-http") else { continue };
        let origin = rest[pos + 1..].to_string();
        if !origin.is_empty() {
            sizes.entry(origin).or_insert(0);
        }
    }

    Ok(rows_from_sizes(sizes, StorageKind::SessionStorage))
}

/// Chromium's service-worker database records one `INITDATA_UNIQUE_ORIGIN:<origin>`
/// key per origin that has a registration, which is exactly the list we want.
fn service_worker_origins(dir: &Path) -> Result<Vec<StorageRow>> {
    let mut sizes: HashMap<String, u64> = HashMap::new();

    for (key, val) in leveldb_entries(dir)? {
        let key = String::from_utf8_lossy(&key);
        if let Some(origin) = key.strip_prefix("INITDATA_UNIQUE_ORIGIN:") {
            if !origin.is_empty() {
                sizes.entry(origin.to_string()).or_insert(0);
            }
        } else if key.starts_with("REGID_TO_ORIGIN:") {
            // Older layout: the registration id maps to the origin in the value.
            let origin = String::from_utf8_lossy(&val).trim().to_string();
            if origin.contains("://") {
                sizes.entry(origin).or_insert(0);
            }
        }
    }

    Ok(rows_from_sizes(sizes, StorageKind::ServiceWorker))
}

fn rows_from_sizes(sizes: HashMap<String, u64>, kind: StorageKind) -> Vec<StorageRow> {
    sizes
        .into_iter()
        .filter_map(|(origin, size)| {
            let host = host_of_origin(&origin)?;
            Some(StorageRow {
                origin,
                host,
                kind,
                size_bytes: size,
            })
        })
        .collect()
}

/// Last-resort origin discovery: look for origin strings in a store's raw files.
/// Gives presence without sizes, which still answers "who is keeping state here".
fn origins_by_scan(dir: &Path, kind: StorageKind) -> Vec<StorageRow> {
    let mut found: HashSet<String> = HashSet::new();

    for entry in walkdir::WalkDir::new(dir)
        .max_depth(2)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        // Keep the read bounded: these stores are small, and a huge file here
        // means something unexpected.
        if entry.metadata().map(|m| m.len()).unwrap_or(0) > 64 * 1024 * 1024 {
            continue;
        }
        if let Ok(bytes) = std::fs::read(entry.path()) {
            found.extend(origins_in_bytes(&bytes));
        }
    }

    found
        .into_iter()
        .filter_map(|origin| {
            let host = host_of_origin(&origin)?;
            Some(StorageRow {
                origin,
                host,
                kind,
                size_bytes: 0,
            })
        })
        .collect()
}

/// Pull `http(s)://host[:port]` strings out of a byte buffer.
fn origins_in_bytes(bytes: &[u8]) -> HashSet<String> {
    const SCHEMES: [&[u8]; 2] = [b"https://", b"http://"];
    let mut out = HashSet::new();

    for scheme in SCHEMES {
        let mut i = 0usize;
        while let Some(pos) = find(&bytes[i..], scheme) {
            let start = i + pos;
            let mut end = start + scheme.len();
            while end < bytes.len() {
                let c = bytes[end];
                let ok = c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':' | b'_');
                if !ok {
                    break;
                }
                end += 1;
            }
            let s = String::from_utf8_lossy(&bytes[start..end]).to_string();
            // A host needs a dot and at least `a.b`; that alone filters binary noise.
            let host = &s[scheme.len()..];
            if host.len() >= 3 && s.len() < 256 && host.contains('.') {
                out.insert(s.trim_end_matches(['.', ':', '-', '_']).to_lowercase());
            }
            i = end.max(start + 1);
        }
    }
    out
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// `https_example.com_0.indexeddb.leveldb` -> `https://example.com`
fn chromium_origin_dir(dir_name: &str) -> Option<String> {
    let stem = dir_name
        .split(".indexeddb")
        .next()
        .unwrap_or(dir_name);
    let (scheme, rest) = stem.split_once('_')?;
    let (host, port) = rest.rsplit_once('_').unwrap_or((rest, "0"));
    if host.is_empty() {
        return None;
    }
    let default_port = matches!((scheme, port), ("https", "0") | ("http", "0"));
    if default_port {
        Some(format!("{scheme}://{host}"))
    } else {
        Some(format!("{scheme}://{host}:{port}"))
    }
}

// ---------------------------------------------------------------- Firefox

fn firefox(p: &Profile) -> Vec<StorageRow> {
    let mut out = Vec::new();

    // Local Storage lives in a SQLite table, which gives exact per-origin sizes.
    let was = p.path.join("webappsstore.sqlite");
    if was.is_file() {
        if let Ok(rows) = firefox_webappsstore(&was) {
            out.extend(rows);
        }
    }

    // storage/default/<origin>/{idb,cache,ls}
    let storage = p.path.join("storage").join("default");
    if storage.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&storage) {
            for e in entries.filter_map(|e| e.ok()) {
                let name = e.file_name().to_string_lossy().to_string();
                let Some(origin) = firefox_origin_dir(&name) else { continue };
                let Some(host) = host_of_origin(&origin) else { continue };
                for (sub, kind) in [
                    ("idb", StorageKind::IndexedDb),
                    ("cache", StorageKind::CacheStorage),
                    ("ls", StorageKind::LocalStorage),
                ] {
                    let dir = e.path().join(sub);
                    if dir.is_dir() {
                        out.push(StorageRow {
                            origin: origin.clone(),
                            host: host.clone(),
                            kind,
                            size_bytes: dir_size(&dir),
                        });
                    }
                }
            }
        }
    }

    merge(out)
}

fn firefox_webappsstore(path: &Path) -> Result<Vec<StorageRow>> {
    let snap = Snapshot::take(path)?;
    let conn = snap.open()?;
    let mut stmt = conn.prepare(
        "SELECT originKey, SUM(LENGTH(key) + LENGTH(value)) FROM webappsstore2 GROUP BY originKey",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (origin_key, size) = row?;
        let Some((host, scheme)) = firefox_origin_key(&origin_key) else { continue };
        out.push(StorageRow {
            origin: format!("{scheme}://{host}"),
            host,
            kind: StorageKind::LocalStorage,
            size_bytes: size.unwrap_or(0).max(0) as u64,
        });
    }
    Ok(out)
}

/// `moc.elpmaxe.:https:443` -> (`example.com`, `https`)
fn firefox_origin_key(key: &str) -> Option<(String, String)> {
    let mut parts = key.split(':');
    let reversed = parts.next()?;
    let scheme = parts.next().unwrap_or("https");
    let host: String = reversed.chars().rev().collect();
    let host = host.trim_start_matches('.').trim_end_matches('.').to_lowercase();
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    Some((host, scheme.to_string()))
}

/// `https+++example.com` -> `https://example.com`
fn firefox_origin_dir(dir_name: &str) -> Option<String> {
    // Partitioned storage appends `^partitionKey=...`.
    let base = dir_name.split('^').next().unwrap_or(dir_name);
    let origin = base.replace("+++", "://").replace('+', ":");
    if origin.contains("://") {
        Some(origin)
    } else {
        None
    }
}

// ---------------------------------------------------------------- shared

fn host_of_origin(origin: &str) -> Option<String> {
    let after = origin.split("://").nth(1)?;
    let host = after.split('/').next()?.split(':').next()?;
    let host = host.trim().to_lowercase();
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    Some(host)
}

/// Collapse duplicate (origin, kind) pairs, summing sizes.
fn merge(rows: Vec<StorageRow>) -> Vec<StorageRow> {
    let mut map: HashMap<(String, &'static str), StorageRow> = HashMap::new();
    for r in rows {
        let key = (r.origin.clone(), r.kind.as_str());
        map.entry(key)
            .and_modify(|e| e.size_bytes += r.size_bytes)
            .or_insert(r);
    }
    map.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chromium_indexeddb_dir_names() {
        assert_eq!(
            chromium_origin_dir("https_example.com_0.indexeddb.leveldb").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            chromium_origin_dir("http_localhost_8080.indexeddb.leveldb").as_deref(),
            Some("http://localhost:8080")
        );
        assert_eq!(chromium_origin_dir("nonsense").as_deref(), None);
    }

    #[test]
    fn firefox_origin_dir_names() {
        assert_eq!(
            firefox_origin_dir("https+++example.com").as_deref(),
            Some("https://example.com")
        );
        // Partitioned storage keeps the top-level site after a caret.
        assert_eq!(
            firefox_origin_dir("https+++tracker.example^partitionKey=%28https%2Cnews.example%29")
                .as_deref(),
            Some("https://tracker.example")
        );
    }

    #[test]
    fn firefox_origin_keys_are_reversed_hosts() {
        assert_eq!(
            firefox_origin_key("moc.elpmaxe.:https:443"),
            Some(("example.com".into(), "https".into()))
        );
        assert_eq!(firefox_origin_key("localhost:http:80"), None);
    }

    #[test]
    fn origins_are_lifted_out_of_binary_noise() {
        let blob = b"\x00\x01reg:https://sw.example.com\x00\x00junkhttps://a.b\x7f";
        let found = origins_in_bytes(blob);
        assert!(found.contains("https://sw.example.com"));
        assert!(found.contains("https://a.b"));
    }

    #[test]
    fn host_is_taken_from_the_origin() {
        assert_eq!(host_of_origin("https://a.example.com:8443").as_deref(), Some("a.example.com"));
        assert_eq!(host_of_origin("https://localhost").as_deref(), None);
    }
}

/// Copy a LevelDB directory so it can be opened without touching the original.
/// Returns the temp dir guard and the path to the copy.
fn copy_dir_to_temp(dir: &Path) -> Result<(tempfile::TempDir, PathBuf)> {
    let tmp = tempfile::Builder::new()
        .prefix("lookingglass-ldb-")
        .tempdir()?;
    let dst_root = tmp.path().join("leveldb");
    std::fs::create_dir_all(&dst_root)?;

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        // The lock file belongs to the running browser; the copy makes its own.
        if name.to_string_lossy() == "LOCK" {
            continue;
        }
        let _ = std::fs::copy(entry.path(), dst_root.join(name));
    }

    Ok((tmp, dst_root))
}
