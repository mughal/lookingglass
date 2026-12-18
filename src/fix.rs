//! Acting on what the audit found.
//!
//! Scanning and fixing are deliberately separate. A scan still writes nothing;
//! everything in this module runs only when someone asks for a named fix, and
//! each one says exactly what it will change before it changes it.
//!
//! Three rules hold for every fix here:
//!
//! * **A browser's own files are only touched while it is closed.** The file
//!   about to be written is opened for exclusive access first; if the browser
//!   holds it, the fix stops and says so rather than racing a running browser
//!   that keeps its own copy in memory.
//! * **Whatever is removed is kept.** Databases are copied and whole
//!   directories are moved, both into `backups/` beside the audit database, so
//!   an undo can put them back.
//! * **Some things are not fixed at all.** Saved passwords, payment cards and
//!   addresses are never deleted: losing a credential is not recoverable from
//!   here. Extensions are never removed or disabled: Chromium signs its
//!   preferences, so editing them makes the browser report corrupted settings
//!   and reset them. Those findings keep their advice and no button.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

use crate::db::Store;
use crate::model::{Family, Profile};

/// Something the tool can change, parsed from what the analysis attached to a
/// finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    /// Set a Windows per-user switch to the value that stops the collection.
    Registry {
        path: String,
        name: String,
        want: u32,
    },
    /// Empty `HKCU\...\Internet Explorer\TypedURLs`.
    TypedUrls,
    /// Cookies and site storage held by one host, in every profile.
    SiteData { host: String },
    /// Cookies belonging to hosts with no visit of their own in this scan.
    ThirdPartyCookies,
    /// Remembered form values.
    Autofill,
    /// The record of what was downloaded and where it was saved.
    Downloads,
}

impl Fix {
    pub fn parse(json: &str) -> Option<Fix> {
        let v: serde_json::Value = serde_json::from_str(json).ok()?;
        let kind = v.get("kind")?.as_str()?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|x| x.to_string());
        match kind {
            "registry" => Some(Fix::Registry {
                path: s("path")?,
                name: s("name")?,
                want: v.get("want")?.as_u64()? as u32,
            }),
            "typed_urls" => Some(Fix::TypedUrls),
            "site_data" => Some(Fix::SiteData { host: s("host")? }),
            "third_party_cookies" => Some(Fix::ThirdPartyCookies),
            "autofill" => Some(Fix::Autofill),
            "downloads" => Some(Fix::Downloads),
            _ => None,
        }
    }

    pub fn to_json(&self) -> String {
        let v = match self {
            Fix::Registry { path, name, want } => serde_json::json!({
                "kind": "registry", "path": path, "name": name, "want": want
            }),
            Fix::TypedUrls => serde_json::json!({ "kind": "typed_urls" }),
            Fix::SiteData { host } => serde_json::json!({ "kind": "site_data", "host": host }),
            Fix::ThirdPartyCookies => serde_json::json!({ "kind": "third_party_cookies" }),
            Fix::Autofill => serde_json::json!({ "kind": "autofill" }),
            Fix::Downloads => serde_json::json!({ "kind": "downloads" }),
        };
        v.to_string()
    }

    /// Short name for the log and for a button's tooltip.
    pub fn kind(&self) -> &'static str {
        match self {
            Fix::Registry { .. } => "registry",
            Fix::TypedUrls => "typed_urls",
            Fix::SiteData { .. } => "site_data",
            Fix::ThirdPartyCookies => "third_party_cookies",
            Fix::Autofill => "autofill",
            Fix::Downloads => "downloads",
        }
    }

    pub fn subject(&self) -> Option<String> {
        match self {
            Fix::Registry { name, .. } => Some(name.clone()),
            Fix::SiteData { host } => Some(host.clone()),
            _ => None,
        }
    }

    pub fn button_label(&self) -> &'static str {
        match self {
            Fix::Registry { .. } => "Preview setting change",
            Fix::TypedUrls => "Preview typed URL cleanup",
            Fix::SiteData { .. } => "Preview site data cleanup",
            Fix::ThirdPartyCookies => "Preview cookie cleanup",
            Fix::Autofill => "Preview autofill cleanup",
            Fix::Downloads => "Preview download history cleanup",
        }
    }
}

/// What a fix would do, worked out before anything is written.
#[derive(Debug, Clone, Default)]
pub struct Preview {
    pub title: String,
    /// What will change, one line each.
    pub lines: Vec<String>,
    /// What will not be touched, and why.
    pub kept: Vec<String>,
    /// Reasons the fix cannot run now. Non-empty means the button is refused.
    pub blocked: Vec<String>,
    pub undoable: bool,
}

/// What a fix did.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub summary: String,
    pub details: Vec<String>,
    /// How to put it back, if it can be put back.
    pub undo: Option<String>,
}

// ---------------------------------------------------------------- previews

pub fn preview(fix: &Fix, store: &Store, run_id: i64) -> Preview {
    match fix {
        Fix::Registry { path, name, want } => preview_registry(path, name, *want),
        Fix::TypedUrls => preview_typed_urls(),
        Fix::SiteData { host } => preview_site_data(store, run_id, host),
        Fix::ThirdPartyCookies => preview_third_party(store, run_id),
        Fix::Autofill => preview_store_rows(store, run_id, "autofill_entries", "remembered form entries"),
        Fix::Downloads => preview_store_rows(store, run_id, "download_records", "download records"),
    }
}

fn preview_registry(path: &str, name: &str, want: u32) -> Preview {
    let current = read_dword(path, name);
    let mut p = Preview {
        title: format!("Set {name} to {want}"),
        undoable: true,
        ..Default::default()
    };
    p.lines.push(format!("HKCU\\{path}"));
    p.lines.push(match current {
        Some(v) => format!("{name}: {v} becomes {want}"),
        None => format!("{name}: not set, becomes {want}"),
    });
    p.lines
        .push("The previous value is kept, so this can be undone.".into());
    if current == Some(want) {
        p.blocked
            .push("It is already set to that value — nothing to change.".into());
    }
    p
}

fn preview_typed_urls() -> Preview {
    let urls = read_typed_urls();
    let mut p = Preview {
        title: "Clear the typed URLs Windows keeps".into(),
        undoable: true,
        ..Default::default()
    };
    if urls.is_empty() {
        p.blocked.push("There are none left to clear.".into());
        return p;
    }
    p.lines.push(format!(
        "{} address(es) under HKCU\\Software\\Microsoft\\Internet Explorer\\TypedURLs",
        urls.len()
    ));
    for (_, url) in urls.iter().take(5) {
        p.lines.push(format!("  {url}"));
    }
    if urls.len() > 5 {
        p.lines.push(format!("  and {} more", urls.len() - 5));
    }
    p.lines
        .push("They are written to the undo record before being deleted.".into());
    p
}

fn preview_site_data(store: &Store, run_id: i64, host: &str) -> Preview {
    let mut p = Preview {
        title: format!("Clear what {host} keeps on this machine"),
        undoable: true,
        ..Default::default()
    };

    let cookies: i64 = store
        .conn
        .query_row(
            "SELECT COUNT(*) FROM cookies c JOIN domains d ON d.id = c.domain_id
             WHERE c.run_id = ?1 AND d.host = ?2",
            rusqlite::params![run_id, host],
            |r| r.get(0),
        )
        .unwrap_or(0);
    p.lines
        .push(format!("{cookies} cookie(s), as of the scan being viewed"));

    let mut stmt = store.conn.prepare(
        "SELECT s.kind, COUNT(*), SUM(s.size_bytes) FROM storage_origins s
         JOIN domains d ON d.id = s.domain_id
         WHERE s.run_id = ?1 AND d.host = ?2 GROUP BY s.kind",
    );
    if let Ok(stmt) = &mut stmt {
        let rows = stmt
            .query_map(rusqlite::params![run_id, host], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                ))
            })
            .map(|it| it.filter_map(|r| r.ok()).collect::<Vec<_>>())
            .unwrap_or_default();
        for (kind, n, bytes) in rows {
            let label = kind.replace('_', " ");
            match kind.as_str() {
                "local_storage" | "indexeddb" => p.lines.push(format!(
                    "{label}: {n} origin(s), {}",
                    crate::util::fmt_bytes(bytes.max(0) as u64)
                )),
                _ => p.kept.push(format!(
                    "{label}: {n} origin(s) left alone — only the browser's own \
                     \"Delete site data\" removes these safely"
                )),
            }
        }
    }

    p.lines.push(
        "Local Storage is edited in place and the database is copied first; IndexedDB \
         directories are moved to the backup folder rather than deleted."
            .into(),
    );
    blocked_by_running_browsers(&mut p, &[Target::Cookies, Target::LocalStorage]);
    p
}

fn preview_third_party(store: &Store, run_id: i64) -> Preview {
    let hosts = third_party_hosts(store, run_id);
    let cookies: i64 = store
        .conn
        .query_row(
            "SELECT COUNT(*) FROM cookies c
             WHERE c.run_id = ?1
               AND NOT EXISTS (SELECT 1 FROM domain_activity a
                               WHERE a.run_id = ?1 AND a.domain_id = c.domain_id
                                 AND a.visit_count > 0)",
            rusqlite::params![run_id],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let mut p = Preview {
        title: "Delete cookies from sites you never visited".into(),
        undoable: true,
        ..Default::default()
    };
    p.lines.push(format!(
        "{cookies} cookie(s) across {} host(s) with no visit of their own",
        hosts.len()
    ));
    for h in hosts.iter().take(6) {
        p.lines.push(format!("  {h}"));
    }
    if hosts.len() > 6 {
        p.lines.push(format!("  and {} more", hosts.len() - 6));
    }
    p.lines.push(
        "Cookies you have from sites you do use are untouched. Each cookie database is \
         copied to the backup folder first."
            .into(),
    );
    p.kept.push(
        "Blocking third-party cookies in the browser is what stops them coming back; \
         this only clears what is there now."
            .into(),
    );
    if hosts.is_empty() {
        p.blocked.push("There are none in this scan.".into());
    }
    blocked_by_running_browsers(&mut p, &[Target::Cookies]);
    p
}

fn preview_store_rows(store: &Store, run_id: i64, key: &str, label: &str) -> Preview {
    let total: i64 = store
        .conn
        .query_row(
            "SELECT COALESCE(SUM(item_count), 0) FROM data_stores
             WHERE run_id = ?1 AND store = ?2",
            rusqlite::params![run_id, key],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let mut p = Preview {
        title: format!("Clear {label}"),
        undoable: true,
        ..Default::default()
    };
    p.lines
        .push(format!("{total} {label}, as of the scan being viewed"));
    if key == "download_records" {
        p.lines
            .push("The downloaded files themselves are not touched.".into());
        p.kept.push(
            "Firefox keeps its download list inside places.sqlite with the rest of your \
             history, so it is left to Firefox's own history window."
                .into(),
        );
    }
    p.lines
        .push("The database is copied to the backup folder before the rows go.".into());
    let target = if key == "autofill_entries" {
        Target::WebData
    } else {
        Target::History
    };
    blocked_by_running_browsers(&mut p, &[target]);
    if total == 0 {
        p.blocked.push("There are none in this scan.".into());
    }
    p
}

// ---------------------------------------------------------------- applying

pub fn apply(fix: &Fix, store: &mut Store, run_id: i64) -> Result<Outcome> {
    let backups = backup_dir(store, fix)?;
    match fix {
        Fix::Registry { path, name, want } => apply_registry(path, name, *want),
        Fix::TypedUrls => apply_typed_urls(),
        Fix::SiteData { host } => apply_site_data(host, &backups),
        Fix::ThirdPartyCookies => {
            let hosts = third_party_hosts(store, run_id);
            apply_cookie_delete(&hosts, &backups, "sites you never visited")
        }
        Fix::Autofill => apply_rows(&backups, Target::WebData),
        Fix::Downloads => apply_rows(&backups, Target::History),
    }
}

fn apply_registry(path: &str, name: &str, want: u32) -> Result<Outcome> {
    use winreg::enums::*;
    use winreg::RegKey;

    let before = read_dword(path, name);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(path)
        .with_context(|| format!("opening HKCU\\{path} for writing"))?;
    key.set_value(name, &want)
        .with_context(|| format!("setting {name}"))?;

    let undo = serde_json::json!({
        "kind": "registry", "path": path, "name": name, "before": before
    })
    .to_string();
    Ok(Outcome {
        summary: match before {
            Some(v) => format!("HKCU\\{path}\\{name}: {v} → {want}"),
            None => format!("HKCU\\{path}\\{name}: set to {want}"),
        },
        details: vec![
            "Windows reads most of these the next time the setting is used; a sign-out \
             and back in makes every one of them take effect."
                .into(),
        ],
        undo: Some(undo),
    })
}

fn apply_typed_urls() -> Result<Outcome> {
    use winreg::enums::*;
    use winreg::RegKey;

    let urls = read_typed_urls();
    if urls.is_empty() {
        bail!("there are no typed URLs left to clear");
    }
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(TYPED_URLS, KEY_READ | KEY_SET_VALUE)
        .context("opening the TypedURLs key for writing")?;
    for (name, _) in &urls {
        key.delete_value(name)
            .with_context(|| format!("deleting {name}"))?;
    }

    let undo = serde_json::json!({ "kind": "typed_urls", "values": urls }).to_string();
    Ok(Outcome {
        summary: format!("Cleared {} typed URL(s) from the registry", urls.len()),
        details: vec![format!("HKCU\\{TYPED_URLS}")],
        undo: Some(undo),
    })
}

fn apply_site_data(host: &str, backups: &Path) -> Result<Outcome> {
    let mut details: Vec<String> = Vec::new();
    let mut restores: Vec<serde_json::Value> = Vec::new();
    let mut cookies_gone = 0usize;
    let mut origins_gone = 0usize;

    for p in crate::profiles::discover() {
        // Cookies.
        let db = cookie_db(&p);
        if db.is_file() {
            guard(&db)?;
            let copy = copy_into(&db, backups, &p.key)?;
            let n = delete_cookies(&db, p.family, &[host.to_string()])?;
            if n > 0 {
                cookies_gone += n;
                details.push(format!("{}: {n} cookie(s)", p.key));
                restores.push(restore_entry(&copy, &db));
            } else {
                let _ = std::fs::remove_file(&copy);
            }
        }

        if p.family != Family::Chromium {
            continue;
        }

        // Local Storage: edit in place, after copying the whole database.
        let ls = p.path.join("Local Storage").join("leveldb");
        if ls.is_dir() {
            guard(&ls.join("LOCK"))?;
            match clear_local_storage(&ls, host, backups, &p.key) {
                Ok(Some((n, copy))) if n > 0 => {
                    origins_gone += 1;
                    details.push(format!("{}: {n} Local Storage key(s)", p.key));
                    restores.push(restore_entry(&copy, &ls));
                }
                Ok(_) => {}
                Err(e) => details.push(format!("{}: Local Storage left alone ({e})", p.key)),
            }
        }

        // IndexedDB: whole directories, moved rather than deleted.
        for (name, from, to) in clear_indexeddb(&p.path, host, backups, &p.key)? {
            origins_gone += 1;
            details.push(format!("{}: IndexedDB {name}", p.key));
            restores.push(restore_entry(&to, &from));
        }
    }

    if cookies_gone == 0 && origins_gone == 0 {
        bail!("nothing for {host} was found in any profile — it may already be gone");
    }

    let undo = serde_json::json!({ "kind": "files", "restore": restores }).to_string();
    Ok(Outcome {
        summary: format!(
            "{host}: {cookies_gone} cookie(s) and {origins_gone} storage location(s) cleared"
        ),
        details,
        undo: Some(undo),
    })
}

fn apply_cookie_delete(hosts: &[String], backups: &Path, what: &str) -> Result<Outcome> {
    if hosts.is_empty() {
        bail!("there is nothing to delete");
    }
    let mut details = Vec::new();
    let mut restores = Vec::new();
    let mut total = 0usize;

    for p in crate::profiles::discover() {
        let db = cookie_db(&p);
        if !db.is_file() {
            continue;
        }
        guard(&db)?;
        let copy = copy_into(&db, backups, &p.key)?;
        let n = delete_cookies(&db, p.family, hosts)?;
        if n > 0 {
            total += n;
            details.push(format!("{}: {n} cookie(s)", p.key));
            restores.push(restore_entry(&copy, &db));
        } else {
            let _ = std::fs::remove_file(&copy);
        }
    }

    if total == 0 {
        bail!("no matching cookies were found — they may already be gone");
    }
    let undo = serde_json::json!({ "kind": "files", "restore": restores }).to_string();
    Ok(Outcome {
        summary: format!("Deleted {total} cookie(s) from {what}"),
        details,
        undo: Some(undo),
    })
}

fn apply_rows(backups: &Path, target: Target) -> Result<Outcome> {
    let mut details = Vec::new();
    let mut restores = Vec::new();
    let mut total = 0usize;

    for p in crate::profiles::discover() {
        let Some(db) = target.path(&p) else { continue };
        if !db.is_file() {
            continue;
        }
        guard(&db)?;
        let copy = copy_into(&db, backups, &p.key)?;
        let n = match (target, p.family) {
            (Target::WebData, Family::Chromium) => delete_rows(&db, &["DELETE FROM autofill"])?,
            (Target::WebData, Family::Firefox) => {
                delete_rows(&db, &["DELETE FROM moz_formhistory"])?
            }
            (Target::History, Family::Chromium) => delete_rows(
                &db,
                &[
                    "DELETE FROM downloads_slices",
                    "DELETE FROM downloads_url_chains",
                    "DELETE FROM downloads",
                ],
            )?,
            _ => 0,
        };
        if n > 0 {
            total += n;
            details.push(format!("{}: {n} row(s)", p.key));
            restores.push(restore_entry(&copy, &db));
        } else {
            let _ = std::fs::remove_file(&copy);
        }
    }

    if total == 0 {
        bail!("no rows matched — they may already be gone");
    }
    let undo = serde_json::json!({ "kind": "files", "restore": restores }).to_string();
    Ok(Outcome {
        summary: format!("Deleted {total} row(s) from {}", target.label()),
        details,
        undo: Some(undo),
    })
}

// ------------------------------------------------------------------- undo

/// Put back what a fix took away, from the record it left behind.
pub fn undo(record: &str) -> Result<String> {
    let v: serde_json::Value = serde_json::from_str(record).context("reading the undo record")?;
    match v.get("kind").and_then(|k| k.as_str()) {
        Some("registry") => {
            use winreg::enums::*;
            use winreg::RegKey;
            let path = v["path"].as_str().unwrap_or_default();
            let name = v["name"].as_str().unwrap_or_default();
            let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(path)?;
            match v.get("before").and_then(|b| b.as_u64()) {
                Some(before) => {
                    key.set_value(name, &(before as u32))?;
                    Ok(format!("HKCU\\{path}\\{name} put back to {before}"))
                }
                None => {
                    let _ = key.delete_value(name);
                    Ok(format!("HKCU\\{path}\\{name} removed again, as it was"))
                }
            }
        }
        Some("typed_urls") => {
            use winreg::enums::*;
            use winreg::RegKey;
            let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(TYPED_URLS)?;
            let mut n = 0;
            if let Some(items) = v.get("values").and_then(|x| x.as_array()) {
                for item in items {
                    let (Some(name), Some(url)) = (
                        item.get(0).and_then(|x| x.as_str()),
                        item.get(1).and_then(|x| x.as_str()),
                    ) else {
                        continue;
                    };
                    key.set_value(name, &url)?;
                    n += 1;
                }
            }
            Ok(format!("{n} typed URL(s) put back"))
        }
        Some("files") => {
            let mut n = 0;
            for item in v
                .get("restore")
                .and_then(|x| x.as_array())
                .cloned()
                .unwrap_or_default()
            {
                let (Some(from), Some(to)) = (
                    item.get("from").and_then(|x| x.as_str()),
                    item.get("to").and_then(|x| x.as_str()),
                ) else {
                    continue;
                };
                let (from, to) = (PathBuf::from(from), PathBuf::from(to));
                if !from.exists() {
                    bail!("the backup at {} is gone", from.display());
                }
                guard(&to)?;
                if from.is_dir() {
                    if to.exists() {
                        std::fs::remove_dir_all(&to).ok();
                    }
                    move_dir(&from, &to)?;
                } else {
                    std::fs::copy(&from, &to)
                        .with_context(|| format!("restoring {}", to.display()))?;
                    // The sidecars belong to the copy that is being replaced.
                    for ext in ["-wal", "-shm"] {
                        let side = PathBuf::from(format!("{}{ext}", to.display()));
                        let _ = std::fs::remove_file(side);
                    }
                }
                n += 1;
            }
            Ok(format!("{n} file(s) or folder(s) put back"))
        }
        _ => bail!("this fix did not record a way back"),
    }
}

// ---------------------------------------------------------------- plumbing

const TYPED_URLS: &str = r"Software\Microsoft\Internet Explorer\TypedURLs";

/// A file a fix writes to, used both to find it and to check it is free.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Cookies,
    LocalStorage,
    WebData,
    History,
}

impl Target {
    fn label(self) -> &'static str {
        match self {
            Target::Cookies => "the cookie databases",
            Target::LocalStorage => "Local Storage",
            Target::WebData => "the autofill database",
            Target::History => "the history database",
        }
    }

    fn path(self, p: &Profile) -> Option<PathBuf> {
        Some(match (self, p.family) {
            (Target::Cookies, _) => cookie_db(p),
            (Target::LocalStorage, Family::Chromium) => {
                p.path.join("Local Storage").join("leveldb").join("LOCK")
            }
            (Target::WebData, Family::Chromium) => p.path.join("Web Data"),
            (Target::WebData, Family::Firefox) => p.path.join("formhistory.sqlite"),
            (Target::History, Family::Chromium) => p.path.join("History"),
            _ => return None,
        })
    }
}

fn cookie_db(p: &Profile) -> PathBuf {
    match p.family {
        Family::Chromium => {
            let network = p.path.join("Network").join("Cookies");
            if network.is_file() {
                network
            } else {
                p.path.join("Cookies")
            }
        }
        Family::Firefox => p.path.join("cookies.sqlite"),
    }
}

/// Is a browser holding a file this fix needs?
#[cfg(windows)]
fn in_use(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    if !path.exists() {
        return false;
    }
    // Share nothing: this succeeds only when no one else has the file open.
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(path)
        .is_err()
}

#[cfg(not(windows))]
fn in_use(_path: &Path) -> bool {
    false
}

/// Refuse to touch a file another process is holding.
fn guard(path: &Path) -> Result<()> {
    if in_use(path) {
        bail!(
            "{} is in use — close the browser that owns it and try again",
            path.display()
        );
    }
    Ok(())
}

fn blocked_by_running_browsers(p: &mut Preview, targets: &[Target]) {
    let mut busy: Vec<String> = Vec::new();
    for profile in crate::profiles::discover() {
        for t in targets {
            if let Some(path) = t.path(&profile) {
                if in_use(&path) && !busy.contains(&profile.browser) {
                    busy.push(profile.browser.clone());
                }
            }
        }
    }
    if !busy.is_empty() {
        busy.sort();
        busy.dedup();
        p.blocked.push(format!(
            "{} is running and holds these files. Close it and try again — a running \
             browser keeps its own copy in memory and would write it back over this.",
            busy.join(", ")
        ));
    }
}

/// Hosts in this scan that hold cookies but were never visited.
fn third_party_hosts(store: &Store, run_id: i64) -> Vec<String> {
    let mut stmt = match store.conn.prepare(
        "SELECT DISTINCT d.host FROM cookies c JOIN domains d ON d.id = c.domain_id
         WHERE c.run_id = ?1
           AND NOT EXISTS (SELECT 1 FROM domain_activity a
                           WHERE a.run_id = ?1 AND a.domain_id = d.id AND a.visit_count > 0)
         ORDER BY d.host",
    ) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map(rusqlite::params![run_id], |r| r.get::<_, String>(0))
        .map(|it| it.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
}

fn delete_cookies(db: &Path, family: Family, hosts: &[String]) -> Result<usize> {
    let conn = rusqlite::Connection::open(db)
        .with_context(|| format!("opening {}", db.display()))?;
    let (table, column) = match family {
        Family::Chromium => ("cookies", "host_key"),
        Family::Firefox => ("moz_cookies", "host"),
    };
    let mut total = 0usize;
    // Chunked so the statement never outgrows SQLite's parameter limit.
    for chunk in hosts.chunks(400) {
        let mut params: Vec<String> = Vec::with_capacity(chunk.len() * 2);
        for h in chunk {
            params.push(h.clone());
            params.push(format!(".{h}"));
        }
        let holes = vec!["?"; params.len()].join(", ");
        let sql = format!("DELETE FROM {table} WHERE {column} IN ({holes})");
        let refs: Vec<&dyn rusqlite::ToSql> =
            params.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        total += conn
            .execute(&sql, refs.as_slice())
            .with_context(|| format!("deleting from {}", db.display()))?;
    }
    Ok(total)
}

fn delete_rows(db: &Path, statements: &[&str]) -> Result<usize> {
    let conn = rusqlite::Connection::open(db)
        .with_context(|| format!("opening {}", db.display()))?;
    let mut total = 0usize;
    for sql in statements {
        // A table missing in this browser version is not a failure.
        if let Ok(n) = conn.execute(sql, []) {
            total += n;
        }
    }
    Ok(total)
}

/// Delete one host's Local Storage keys, after copying the database.
///
/// Returns how many keys went, and where the copy is. Chromium's Local Storage
/// uses LevelDB's default comparator, so it can be edited; IndexedDB uses a
/// comparator of its own and is moved as a directory instead.
fn clear_local_storage(
    dir: &Path,
    host: &str,
    backups: &Path,
    profile_key: &str,
) -> Result<Option<(usize, PathBuf)>> {
    use rusty_leveldb::{LdbIterator, Options, DB};

    // Find the keys first, so an untouched database is never copied.
    let mut opts = Options::default();
    opts.create_if_missing = false;
    let mut db = DB::open(dir, opts).map_err(|e| anyhow::anyhow!("{e}"))?;

    let mut doomed: Vec<Vec<u8>> = Vec::new();
    {
        let mut it = db.new_iter().map_err(|e| anyhow::anyhow!("{e}"))?;
        while it.advance() {
            let Some((key, _)) = it.current() else { break };
            let key = key.to_vec();
            let origin = if let Some(rest) = key.strip_prefix(b"META:".as_slice()) {
                String::from_utf8_lossy(rest).to_string()
            } else if let Some(rest) = key.strip_prefix(b"_".as_slice()) {
                let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
                String::from_utf8_lossy(&rest[..end]).to_string()
            } else {
                continue;
            };
            if origin_is_host(&origin, host) {
                doomed.push(key);
            }
        }
    }
    if doomed.is_empty() {
        return Ok(None);
    }

    const MAX_BACKUP: u64 = 256 * 1024 * 1024;
    if dir_size(dir) > MAX_BACKUP {
        bail!("the Local Storage database is larger than 256 MB, too big to back up first");
    }
    let copy = copy_dir_into(dir, backups, profile_key)?;

    let n = doomed.len();
    for key in doomed {
        db.delete(&key).map_err(|e| anyhow::anyhow!("{e}"))?;
    }
    db.flush().map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(Some((n, copy)))
}

/// Move one host's IndexedDB directories into the backup folder.
///
/// Moved, not deleted: the directory is the whole of that origin's database,
/// and a move is both instant and reversible. IndexedDB is never opened here,
/// because Chromium gives it a comparator of its own that other LevelDB
/// implementations cannot read.
///
/// Returns `(directory name, where it was, where it went)` for each one.
fn clear_indexeddb(
    profile: &Path,
    host: &str,
    backups: &Path,
    profile_key: &str,
) -> Result<Vec<(String, PathBuf, PathBuf)>> {
    let mut moved = Vec::new();
    let Ok(entries) = std::fs::read_dir(profile.join("IndexedDB")) else {
        return Ok(moved);
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !origin_dir_is_host(&name, host) {
            continue;
        }
        std::fs::create_dir_all(backups)?;
        let to = backups.join(format!("{}--{name}", slug(profile_key)));
        move_dir(&e.path(), &to).with_context(|| format!("moving {}", e.path().display()))?;
        moved.push((name, e.path(), to));
    }
    Ok(moved)
}

fn origin_is_host(origin: &str, host: &str) -> bool {
    url::Url::parse(origin)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case(host)))
        .unwrap_or(false)
}

/// `https_example.com_0.indexeddb.leveldb` belongs to `example.com`?
fn origin_dir_is_host(dir_name: &str, host: &str) -> bool {
    if !dir_name.contains(".indexeddb") {
        return false;
    }
    let stem = dir_name.split(".indexeddb").next().unwrap_or(dir_name);
    let Some((_scheme, rest)) = stem.split_once('_') else {
        return false;
    };
    let (dir_host, _port) = rest.rsplit_once('_').unwrap_or((rest, "0"));
    dir_host.eq_ignore_ascii_case(host)
}

// ---------------------------------------------------------------- backups

/// A folder of its own for each fix, beside the audit database.
fn backup_dir(store: &Store, fix: &Fix) -> Result<PathBuf> {
    let base = store
        .path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let dir = base
        .join("backups")
        .join(format!("{stamp}-{}", slug(fix.kind())));
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir)
}

fn copy_into(file: &Path, backups: &Path, profile_key: &str) -> Result<PathBuf> {
    std::fs::create_dir_all(backups)?;
    let name = file
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".into());
    let to = backups.join(format!("{}--{name}", slug(profile_key)));
    std::fs::copy(file, &to).with_context(|| format!("copying {}", file.display()))?;
    Ok(to)
}

fn copy_dir_into(dir: &Path, backups: &Path, profile_key: &str) -> Result<PathBuf> {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "dir".into());
    let to = backups.join(format!("{}--{name}", slug(profile_key)));
    copy_dir(dir, &to)?;
    Ok(to)
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn move_dir(from: &Path, to: &Path) -> Result<()> {
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    // Across volumes rename fails; copy and then remove.
    copy_dir(from, to)?;
    std::fs::remove_dir_all(from)?;
    Ok(())
}

fn dir_size(dir: &Path) -> u64 {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

fn restore_entry(from: &Path, to: &Path) -> serde_json::Value {
    serde_json::json!({ "from": from.to_string_lossy(), "to": to.to_string_lossy() })
}

fn slug(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .collect()
}

// --------------------------------------------------------------- registry

fn read_dword(path: &str, name: &str) -> Option<u32> {
    use winreg::enums::*;
    use winreg::RegKey;
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(path, KEY_READ)
        .ok()?
        .get_value::<u32, _>(name)
        .ok()
}

/// The typed URLs, as `(value name, url)` pairs.
fn read_typed_urls() -> Vec<(String, String)> {
    use winreg::enums::*;
    use winreg::RegKey;
    let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(TYPED_URLS, KEY_READ)
    else {
        return Vec::new();
    };
    key.enum_values()
        .filter_map(|v| v.ok())
        .filter_map(|(name, value)| {
            let url = value.to_string();
            if url.is_empty() {
                None
            } else {
                Some((name, url))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fix_specs_survive_a_round_trip() {
        for fix in [
            Fix::Registry {
                path: r"Software\Thing".into(),
                name: "Enabled".into(),
                want: 0,
            },
            Fix::TypedUrls,
            Fix::SiteData {
                host: "example.test".into(),
            },
            Fix::ThirdPartyCookies,
            Fix::Autofill,
            Fix::Downloads,
        ] {
            assert_eq!(Fix::parse(&fix.to_json()), Some(fix));
        }
    }

    #[test]
    fn nonsense_is_not_a_fix() {
        assert_eq!(Fix::parse(""), None);
        assert_eq!(Fix::parse("{}"), None);
        assert_eq!(Fix::parse(r#"{"kind":"format_c_drive"}"#), None);
        // A site fix without a host names nothing, so it is not one.
        assert_eq!(Fix::parse(r#"{"kind":"site_data"}"#), None);
    }

    #[test]
    fn an_origin_belongs_to_its_host_only() {
        assert!(origin_is_host("https://example.test", "example.test"));
        assert!(origin_is_host("http://example.test:8080", "example.test"));
        assert!(!origin_is_host("https://evil.test", "example.test"));
        // A host that merely ends with the name is a different site.
        assert!(!origin_is_host("https://notexample.test", "example.test"));
    }

    /// A throwaway directory that cleans itself up.
    struct Temp(PathBuf);

    impl Temp {
        fn new(tag: &str) -> Temp {
            let dir = std::env::temp_dir().join(format!(
                "lookingglass-fix-test-{tag}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Temp(dir)
        }
        fn join(&self, p: &str) -> PathBuf {
            self.0.join(p)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn cookies_go_by_host_and_nothing_else_does() {
        let tmp = Temp::new("cookies");
        let db = tmp.join("Cookies");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE cookies (host_key TEXT, name TEXT);
             INSERT INTO cookies VALUES ('example.test', 'a');
             INSERT INTO cookies VALUES ('.example.test', 'b');
             INSERT INTO cookies VALUES ('www.example.test', 'c');
             INSERT INTO cookies VALUES ('notexample.test', 'd');
             INSERT INTO cookies VALUES ('other.test', 'e');",
        )
        .unwrap();
        drop(conn);

        let gone = delete_cookies(&db, Family::Chromium, &["example.test".to_string()]).unwrap();
        assert_eq!(gone, 2, "the host and its dotted form, and only those");

        let conn = rusqlite::Connection::open(&db).unwrap();
        let left: Vec<String> = conn
            .prepare("SELECT host_key FROM cookies ORDER BY host_key")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .filter_map(|r| r.ok())
            .collect();
        // A subdomain is a different host, and so is one that merely ends the same.
        assert_eq!(left, ["notexample.test", "other.test", "www.example.test"]);
    }

    #[test]
    fn rows_go_and_a_missing_table_is_not_a_failure() {
        let tmp = Temp::new("rows");
        let db = tmp.join("Web Data");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE autofill (name TEXT);
             INSERT INTO autofill VALUES ('a'), ('b'), ('c');",
        )
        .unwrap();
        drop(conn);

        let gone = delete_rows(&db, &["DELETE FROM no_such_table", "DELETE FROM autofill"]).unwrap();
        assert_eq!(gone, 3);
    }

    #[test]
    fn local_storage_loses_one_origin_and_keeps_the_rest() {
        use rusty_leveldb::{Options, DB};

        let tmp = Temp::new("leveldb");
        let dir = tmp.join("leveldb");
        let backups = tmp.join("backups");

        let mut opts = Options::default();
        opts.create_if_missing = true;
        let mut db = DB::open(&dir, opts).unwrap();
        db.put(b"META:https://example.test", b"meta").unwrap();
        db.put(b"_https://example.test\0token", b"value").unwrap();
        db.put(b"META:https://other.test", b"meta").unwrap();
        db.put(b"_https://other.test\0token", b"value").unwrap();
        db.flush().unwrap();
        drop(db);

        let (gone, copy) = clear_local_storage(&dir, "example.test", &backups, "Test/Profile")
            .unwrap()
            .expect("the origin was there");
        assert_eq!(gone, 2);
        assert!(copy.is_dir(), "the database is copied before it is edited");

        let mut opts = Options::default();
        opts.create_if_missing = false;
        let mut db = DB::open(&dir, opts).unwrap();
        assert!(db.get(b"META:https://example.test").is_none());
        assert!(db.get(b"_https://example.test\0token").is_none());
        assert!(db.get(b"META:https://other.test").is_some());
        assert!(db.get(b"_https://other.test\0token").is_some());
        drop(db);

        // A host with nothing stored leaves the database untouched.
        assert!(clear_local_storage(&dir, "absent.test", &backups, "Test/Profile")
            .unwrap()
            .is_none());
    }

    #[test]
    fn indexeddb_is_moved_to_the_backup_and_can_come_back() {
        let tmp = Temp::new("idb");
        let profile = tmp.join("Profile 1");
        let idb = profile.join("IndexedDB");
        let mine = idb.join("https_example.test_0.indexeddb.leveldb");
        let theirs = idb.join("https_other.test_0.indexeddb.leveldb");
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::create_dir_all(&theirs).unwrap();
        std::fs::write(mine.join("CURRENT"), b"MANIFEST-000001").unwrap();
        std::fs::write(theirs.join("CURRENT"), b"MANIFEST-000001").unwrap();
        let backups = tmp.join("backups");

        let moved = clear_indexeddb(&profile, "example.test", &backups, "Test/Profile").unwrap();
        assert_eq!(moved.len(), 1);
        assert!(!mine.exists(), "the origin's directory is gone from the profile");
        assert!(theirs.exists(), "another origin is untouched");

        let (_, from, to) = &moved[0];
        assert!(to.join("CURRENT").is_file(), "it was moved, not deleted");

        // And the undo record puts it back where it was.
        let record =
            serde_json::json!({ "kind": "files", "restore": [restore_entry(to, from)] }).to_string();
        undo(&record).unwrap();
        assert!(mine.join("CURRENT").is_file());
    }

    #[test]
    fn a_registry_value_is_written_and_put_back() {
        // Our own scratch key, not a real Windows setting.
        const KEY: &str = r"Software\LookingGlass\SelfTest";
        let name = "FixTestValue";

        // It does not exist yet, so the undo should remove it again.
        let outcome = apply_registry(KEY, name, 1).unwrap();
        assert_eq!(read_dword(KEY, name), Some(1));

        undo(&outcome.undo.unwrap()).unwrap();
        assert_eq!(read_dword(KEY, name), None, "put back to not being set");

        // With a value already there, the undo restores that value.
        apply_registry(KEY, name, 7).unwrap();
        let outcome = apply_registry(KEY, name, 0).unwrap();
        assert_eq!(read_dword(KEY, name), Some(0));
        undo(&outcome.undo.unwrap()).unwrap();
        assert_eq!(read_dword(KEY, name), Some(7));

        // Clean up after ourselves.
        use winreg::enums::*;
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let _ = hkcu.delete_subkey_all(KEY);
    }

    #[test]
    fn indexeddb_directories_are_matched_by_host() {
        assert!(origin_dir_is_host(
            "https_example.test_0.indexeddb.leveldb",
            "example.test"
        ));
        assert!(origin_dir_is_host(
            "https_example.test_0.indexeddb.blob",
            "example.test"
        ));
        assert!(!origin_dir_is_host(
            "https_other.test_0.indexeddb.leveldb",
            "example.test"
        ));
        assert!(!origin_dir_is_host("Local Storage", "example.test"));
    }
}
