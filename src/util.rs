//! Small shared helpers: time conversion, locked-database snapshots, byte formatting.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Microseconds between 1601-01-01 (WebKit/Chromium epoch) and 1970-01-01 (Unix epoch).
const WEBKIT_UNIX_DELTA_US: i64 = 11_644_473_600_000_000;

/// Current wall-clock time as Unix milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Chromium stores times as microseconds since 1601-01-01 UTC.
pub fn webkit_us_to_unix_ms(us: i64) -> Option<i64> {
    if us <= 0 {
        return None;
    }
    Some((us - WEBKIT_UNIX_DELTA_US) / 1000)
}

/// Firefox stores `places.sqlite` times as microseconds since the Unix epoch.
pub fn firefox_us_to_unix_ms(us: i64) -> Option<i64> {
    if us <= 0 {
        None
    } else {
        Some(us / 1000)
    }
}

/// Firefox stores cookie expiry as *seconds* since the Unix epoch.
pub fn unix_s_to_ms(s: i64) -> Option<i64> {
    if s <= 0 {
        None
    } else {
        Some(s * 1000)
    }
}

/// Render a Unix-millisecond timestamp as `YYYY-MM-DD HH:MM` in local time.
pub fn fmt_ts(ms: Option<i64>) -> String {
    match ms {
        None => "-".to_string(),
        Some(ms) => match chrono::DateTime::from_timestamp_millis(ms) {
            None => "-".to_string(),
            Some(dt) => chrono::DateTime::<chrono::Local>::from(dt)
                .format("%Y-%m-%d %H:%M")
                .to_string(),
        },
    }
}

pub fn fmt_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", b, UNITS[0])
    } else {
        format!("{:.1} {}", v, UNITS[i])
    }
}

/// A read-only copy of a browser database, kept alive for as long as the guard lives.
///
/// Browsers hold their SQLite files open while running. We never write to a browser
/// file, so every read goes through a throwaway copy taken with the write-ahead log
/// and shared-memory sidecars, then opened read-only.
pub struct Snapshot {
    _dir: tempfile::TempDir,
    pub path: PathBuf,
}

impl Snapshot {
    pub fn take(src: &Path) -> Result<Snapshot> {
        let dir = tempfile::Builder::new()
            .prefix("lookingglass-")
            .tempdir()
            .context("creating a temporary directory for the database snapshot")?;

        let name = src
            .file_name()
            .map(|n| n.to_owned())
            .unwrap_or_else(|| "db".into());
        let dst = dir.path().join(&name);

        // A browser mid-write can hold the file without sharing it for a moment.
        // Retry briefly before giving up on this source.
        let mut last_err = None;
        for attempt in 0..3 {
            match std::fs::copy(src, &dst) {
                Ok(_) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 2 {
                        std::thread::sleep(std::time::Duration::from_millis(150));
                    }
                }
            }
        }
        if let Some(e) = last_err {
            return Err(e).with_context(|| {
                format!(
                    "copying {} — the browser is holding it open without sharing it",
                    src.display()
                )
            });
        }

        // Sidecars are best-effort: a database checkpointed at close has none.
        for suffix in ["-wal", "-shm"] {
            let mut side_src = src.as_os_str().to_owned();
            side_src.push(suffix);
            let side_src = PathBuf::from(side_src);
            if side_src.exists() {
                let mut side_dst = dst.as_os_str().to_owned();
                side_dst.push(suffix);
                let _ = std::fs::copy(&side_src, PathBuf::from(side_dst));
            }
        }

        Ok(Snapshot { _dir: dir, path: dst })
    }

    /// Open the snapshot read-only. The original browser file is never touched again.
    pub fn open(&self) -> Result<rusqlite::Connection> {
        let conn = rusqlite::Connection::open_with_flags(
            &self.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("opening snapshot {}", self.path.display()))?;
        Ok(conn)
    }
}

/// Total size of a directory tree, following no symlinks. Errors are skipped.
pub fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    for entry in walkdir::WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        if entry.file_type().is_file() {
            if let Ok(md) = entry.metadata() {
                total += md.len();
            }
        }
    }
    total
}
