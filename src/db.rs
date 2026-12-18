//! The local SQLite store: schema, writers, and the queries the UI reads.
//!
//! Nothing here ever writes to a browser's own files. This database is the only
//! thing the tool creates, and `purge_urls` empties the one table that holds
//! full URLs if you would rather keep only domain-level aggregates.

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::model::*;

pub const SCHEMA_VERSION: i64 = 5;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS scan_runs (
    id               INTEGER PRIMARY KEY,
    started_at       INTEGER NOT NULL,
    finished_at      INTEGER,
    tool_version     TEXT    NOT NULL,
    machine          TEXT,
    profiles_scanned INTEGER NOT NULL DEFAULT 0,
    warnings         INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS profiles (
    id           INTEGER PRIMARY KEY,
    browser      TEXT NOT NULL,
    family       TEXT NOT NULL,
    profile_key  TEXT NOT NULL UNIQUE,
    display_name TEXT,
    path         TEXT NOT NULL,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS domains (
    id                 INTEGER PRIMARY KEY,
    host               TEXT NOT NULL UNIQUE,
    etld1              TEXT,
    classification     TEXT,
    tracker_owner      TEXT,
    sensitive_category TEXT
);
CREATE INDEX IF NOT EXISTS idx_domains_etld1 ON domains(etld1);

CREATE TABLE IF NOT EXISTS domain_activity (
    run_id      INTEGER NOT NULL,
    profile_id  INTEGER NOT NULL,
    domain_id   INTEGER NOT NULL,
    visit_count INTEGER NOT NULL DEFAULT 0,
    url_count   INTEGER NOT NULL DEFAULT 0,
    first_visit INTEGER,
    last_visit  INTEGER,
    PRIMARY KEY (run_id, profile_id, domain_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_activity_domain ON domain_activity(domain_id);

-- Full URLs live only here. Dropping this table leaves every aggregate intact.
CREATE TABLE IF NOT EXISTS urls (
    id              INTEGER PRIMARY KEY,
    run_id          INTEGER NOT NULL,
    profile_id      INTEGER NOT NULL,
    domain_id       INTEGER NOT NULL,
    url             TEXT    NOT NULL,
    title           TEXT,
    visit_count     INTEGER NOT NULL DEFAULT 0,
    last_visit      INTEGER,
    tracking_params TEXT
);
CREATE INDEX IF NOT EXISTS idx_urls_domain ON urls(run_id, domain_id);

-- Full-text index over the URL table above. External content: the index
-- holds no copy of the text, only the terms, and reads rows back from `urls`.
-- It is filled as each profile is written and rebuilt after a purge.
CREATE VIRTUAL TABLE IF NOT EXISTS urls_fts USING fts5(
    title,
    url,
    content='urls',
    content_rowid='id',
    tokenize="unicode61 remove_diacritics 2"
);

CREATE TABLE IF NOT EXISTS cookies (
    id            INTEGER PRIMARY KEY,
    run_id        INTEGER NOT NULL,
    profile_id    INTEGER NOT NULL,
    domain_id     INTEGER NOT NULL,
    name          TEXT NOT NULL,
    path          TEXT,
    is_secure     INTEGER NOT NULL DEFAULT 0,
    is_httponly   INTEGER NOT NULL DEFAULT 0,
    samesite      TEXT,
    is_persistent INTEGER NOT NULL DEFAULT 0,
    expires_at    INTEGER,
    partition_key TEXT
);
CREATE INDEX IF NOT EXISTS idx_cookies_domain ON cookies(run_id, domain_id);

CREATE TABLE IF NOT EXISTS storage_origins (
    id         INTEGER PRIMARY KEY,
    run_id     INTEGER NOT NULL,
    profile_id INTEGER NOT NULL,
    domain_id  INTEGER NOT NULL,
    origin     TEXT NOT NULL,
    kind       TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_storage_domain ON storage_origins(run_id, domain_id);

CREATE TABLE IF NOT EXISTS extensions (
    id               INTEGER PRIMARY KEY,
    run_id           INTEGER NOT NULL,
    profile_id       INTEGER NOT NULL,
    ext_id           TEXT NOT NULL,
    name             TEXT,
    version          TEXT,
    enabled          INTEGER,
    permissions      TEXT,
    host_permissions TEXT,
    risk             INTEGER NOT NULL DEFAULT 0,
    risk_notes       TEXT
);

-- Item counts for stores that hold sensitive data. Counts only; no values.
CREATE TABLE IF NOT EXISTS data_stores (
    id         INTEGER PRIMARY KEY,
    run_id     INTEGER NOT NULL,
    profile_id INTEGER NOT NULL,
    store      TEXT NOT NULL,
    item_count INTEGER NOT NULL DEFAULT 0,
    note       TEXT
);

CREATE TABLE IF NOT EXISTS registry_settings (
    id         INTEGER PRIMARY KEY,
    run_id     INTEGER NOT NULL,
    area       TEXT NOT NULL,
    key_path   TEXT NOT NULL,
    value_name TEXT NOT NULL,
    value_data TEXT,
    meaning    TEXT,
    verdict    TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id       INTEGER PRIMARY KEY,
    run_id   INTEGER NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    title    TEXT NOT NULL,
    detail   TEXT,
    subject  TEXT,
    count    INTEGER NOT NULL DEFAULT 0,
    -- What the reader can do about it, and the fix the tool can carry out
    -- itself when there is one, as JSON. A fix only ever runs when asked.
    action   TEXT,
    fix      TEXT,
    guide_profiles TEXT
);

-- Every fix that was carried out, with the way back where there is one.
CREATE TABLE IF NOT EXISTS fix_log (
    id         INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL,
    run_id     INTEGER,
    kind       TEXT NOT NULL,
    subject    TEXT,
    summary    TEXT NOT NULL,
    details    TEXT,
    undo       TEXT,
    undone_at  INTEGER
);

CREATE TABLE IF NOT EXISTS scan_warnings (
    id      INTEGER PRIMARY KEY,
    run_id  INTEGER NOT NULL,
    profile TEXT,
    source  TEXT,
    message TEXT
);
"#;

pub struct Store {
    pub conn: Connection,
    /// Where this store lives. Backups taken by a fix sit beside it.
    pub path: PathBuf,
    domain_cache: HashMap<String, i64>,
    profile_cache: HashMap<String, i64>,
}

/// `%LOCALAPPDATA%\LookingGlass\audit.db`
pub fn default_db_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("LookingGlass").join("audit.db")
}

/// The tool used to be called PrivacyScope and kept its store in
/// `%LOCALAPPDATA%\PrivacyScope`. Move it under the new name on first run so
/// earlier scans stay in the history instead of being orphaned.
///
/// Returns the old and new directory when something was moved.
pub fn migrate_legacy_store() -> Option<(PathBuf, PathBuf)> {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from)?;
    let old_dir = base.join("PrivacyScope");
    let new_dir = base.join("LookingGlass");

    if !old_dir.join("audit.db").is_file() || new_dir.join("audit.db").exists() {
        return None;
    }
    std::fs::create_dir_all(&new_dir).ok()?;

    // The write-ahead log and shared-memory sidecars belong with the database.
    for name in ["audit.db", "audit.db-wal", "audit.db-shm"] {
        let from = old_dir.join(name);
        if !from.is_file() {
            continue;
        }
        let to = new_dir.join(name);
        if std::fs::rename(&from, &to).is_err() {
            // Across volumes, or while another process holds it: copy instead.
            if std::fs::copy(&from, &to).is_ok() {
                let _ = std::fs::remove_file(&from);
            }
        }
    }

    // Only succeeds once nothing is left in it, which is what we want.
    let _ = std::fs::remove_dir(&old_dir);
    Some((old_dir, new_dir))
}

/// Bring a database written by an older build up to the current schema.
///
/// `CREATE TABLE IF NOT EXISTS` leaves an existing table alone, so a column
/// added later has to be added here too. Each step is written so that running
/// it against a database that already has the column is harmless.
fn upgrade(conn: &Connection) -> Result<()> {
    let have: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if have >= SCHEMA_VERSION {
        return Ok(());
    }
    // v2: findings carry the suggested action alongside the description.
    let _ = conn.execute_batch("ALTER TABLE findings ADD COLUMN action TEXT");

    // v3: a full-text index over the URLs. The table itself is created by the
    // schema above; fill it from whatever URLs an earlier build already stored.
    if have < 3 {
        let _ = conn.execute_batch("INSERT INTO urls_fts(urls_fts) VALUES('rebuild')");
    }

    if conn.prepare("SELECT guide_profiles FROM findings LIMIT 0").is_err() {
        conn.execute_batch("ALTER TABLE findings ADD COLUMN guide_profiles TEXT")?;
    }
    // v4: findings can carry a fix the tool knows how to carry out.
    let _ = conn.execute_batch("ALTER TABLE findings ADD COLUMN fix TEXT");
    Ok(())
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening store {}", path.display()))?;

        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA).context("applying schema")?;
        upgrade(&conn)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;

        Ok(Store {
            conn,
            path: path.to_path_buf(),
            domain_cache: HashMap::new(),
            profile_cache: HashMap::new(),
        })
    }

    // ---- run bookkeeping -------------------------------------------------

    pub fn begin_run(&mut self, version: &str) -> Result<i64> {
        let machine = std::env::var("COMPUTERNAME").unwrap_or_default();
        self.conn.execute(
            "INSERT INTO scan_runs (started_at, tool_version, machine) VALUES (?1, ?2, ?3)",
            params![crate::util::now_ms(), version, machine],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn finish_run(&mut self, run_id: i64, profiles: usize, warnings: usize) -> Result<()> {
        self.conn.execute(
            "UPDATE scan_runs SET finished_at = ?1, profiles_scanned = ?2, warnings = ?3 WHERE id = ?4",
            params![crate::util::now_ms(), profiles as i64, warnings as i64, run_id],
        )?;
        Ok(())
    }

    pub fn latest_run(&self) -> Result<Option<i64>> {
        let id = self
            .conn
            .query_row(
                "SELECT id FROM scan_runs WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(id)
    }

    // ---- identity tables -------------------------------------------------

    pub fn profile_id(&mut self, p: &Profile) -> Result<i64> {
        if let Some(id) = self.profile_cache.get(&p.key) {
            return Ok(*id);
        }
        let now = crate::util::now_ms();
        self.conn.execute(
            "INSERT INTO profiles (browser, family, profile_key, display_name, path, first_seen, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
             ON CONFLICT(profile_key) DO UPDATE SET
                 display_name = excluded.display_name,
                 path         = excluded.path,
                 last_seen    = excluded.last_seen",
            params![
                p.browser,
                p.family.as_str(),
                p.key,
                p.display_name,
                p.path.to_string_lossy(),
                now
            ],
        )?;
        let id: i64 = self.conn.query_row(
            "SELECT id FROM profiles WHERE profile_key = ?1",
            params![p.key],
            |r| r.get(0),
        )?;
        self.profile_cache.insert(p.key.clone(), id);
        Ok(id)
    }

    pub fn domain_id(&mut self, host: &str) -> Result<i64> {
        if let Some(id) = self.domain_cache.get(host) {
            return Ok(*id);
        }
        let etld1 = crate::analysis::etld1(host);
        self.conn.execute(
            "INSERT INTO domains (host, etld1) VALUES (?1, ?2) ON CONFLICT(host) DO NOTHING",
            params![host, etld1],
        )?;
        let id: i64 = self.conn.query_row(
            "SELECT id FROM domains WHERE host = ?1",
            params![host],
            |r| r.get(0),
        )?;
        self.domain_cache.insert(host.to_string(), id);
        Ok(id)
    }

    // ---- writers ---------------------------------------------------------

    /// Persist one profile's scan. Runs as a single transaction so a partial
    /// read never leaves half a profile in the store.
    pub fn write_profile_scan(
        &mut self,
        run_id: i64,
        profile: &Profile,
        scan: &ProfileScan,
        keep_urls: bool,
    ) -> Result<()> {
        let profile_id = self.profile_id(profile)?;

        // Resolve every host to a domain id before opening the transaction, so the
        // borrow of `self.conn` below stays exclusive and short.
        let mut hosts: Vec<&str> = Vec::new();
        hosts.extend(scan.history.iter().map(|h| h.host.as_str()));
        hosts.extend(scan.cookies.iter().map(|c| c.host.as_str()));
        hosts.extend(scan.storage.iter().map(|s| s.host.as_str()));
        hosts.sort_unstable();
        hosts.dedup();
        let mut ids: HashMap<String, i64> = HashMap::with_capacity(hosts.len());
        for h in hosts {
            if h.is_empty() {
                continue;
            }
            let id = self.domain_id(h)?;
            ids.insert(h.to_string(), id);
        }

        // Aggregate history to domain level.
        struct Agg {
            visits: i64,
            urls: i64,
            first: Option<i64>,
            last: Option<i64>,
        }
        let mut agg: HashMap<i64, Agg> = HashMap::new();
        for h in &scan.history {
            let Some(&did) = ids.get(&h.host) else { continue };
            let e = agg.entry(did).or_insert(Agg {
                visits: 0,
                urls: 0,
                first: None,
                last: None,
            });
            e.visits += h.visit_count;
            e.urls += 1;
            e.first = min_opt(e.first, h.first_visit);
            e.last = max_opt(e.last, h.last_visit);
        }

        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO domain_activity (run_id, profile_id, domain_id, visit_count, url_count, first_visit, last_visit)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(run_id, profile_id, domain_id) DO UPDATE SET
                     visit_count = visit_count + excluded.visit_count,
                     url_count   = url_count + excluded.url_count",
            )?;
            for (did, a) in &agg {
                stmt.execute(params![run_id, profile_id, did, a.visits, a.urls, a.first, a.last])?;
            }

            if keep_urls {
                let mut stmt = tx.prepare(
                    "INSERT INTO urls (run_id, profile_id, domain_id, url, title, visit_count, last_visit, tracking_params)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?;
                for h in &scan.history {
                    let Some(&did) = ids.get(&h.host) else { continue };
                    let tp = crate::analysis::tracking_params_in(&h.url);
                    let tp = if tp.is_empty() { None } else { Some(tp.join(",")) };
                    stmt.execute(params![
                        run_id,
                        profile_id,
                        did,
                        h.url,
                        h.title,
                        h.visit_count,
                        h.last_visit,
                        tp
                    ])?;
                }

                // Index what was just written. A profile is written once per
                // run, so this adds each row exactly once.
                tx.execute(
                    "INSERT INTO urls_fts(rowid, title, url)
                     SELECT id, COALESCE(title, ''), url FROM urls
                     WHERE run_id = ?1 AND profile_id = ?2",
                    params![run_id, profile_id],
                )?;
            }

            let mut stmt = tx.prepare(
                "INSERT INTO cookies (run_id, profile_id, domain_id, name, path, is_secure, is_httponly, samesite, is_persistent, expires_at, partition_key)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            for c in &scan.cookies {
                let Some(&did) = ids.get(&c.host) else { continue };
                stmt.execute(params![
                    run_id,
                    profile_id,
                    did,
                    c.name,
                    c.path,
                    c.is_secure as i64,
                    c.is_httponly as i64,
                    c.samesite,
                    c.is_persistent as i64,
                    c.expires_at,
                    c.partition_key
                ])?;
            }

            let mut stmt = tx.prepare(
                "INSERT INTO storage_origins (run_id, profile_id, domain_id, origin, kind, size_bytes)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for s in &scan.storage {
                let Some(&did) = ids.get(&s.host) else { continue };
                stmt.execute(params![
                    run_id,
                    profile_id,
                    did,
                    s.origin,
                    s.kind.as_str(),
                    s.size_bytes as i64
                ])?;
            }

            let mut stmt = tx.prepare(
                "INSERT INTO extensions (run_id, profile_id, ext_id, name, version, enabled, permissions, host_permissions, risk, risk_notes)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for e in &scan.extensions {
                let (risk, notes) = crate::analysis::extension_risk(e);
                stmt.execute(params![
                    run_id,
                    profile_id,
                    e.ext_id,
                    e.name,
                    e.version,
                    e.enabled.map(|b| b as i64),
                    e.permissions.join(", "),
                    e.host_permissions.join(", "),
                    risk,
                    notes
                ])?;
            }

            let mut stmt = tx.prepare(
                "INSERT INTO data_stores (run_id, profile_id, store, item_count, note)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for d in &scan.data_stores {
                stmt.execute(params![run_id, profile_id, d.store, d.item_count, d.note])?;
            }

            let mut stmt = tx.prepare(
                "INSERT INTO scan_warnings (run_id, profile, source, message) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for w in &scan.warnings {
                stmt.execute(params![run_id, w.profile, w.source, w.message])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn write_registry(&mut self, run_id: i64, rows: &[RegistryRow]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO registry_settings (run_id, area, key_path, value_name, value_data, meaning, verdict)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for r in rows {
                stmt.execute(params![
                    run_id,
                    r.area,
                    r.key_path,
                    r.value_name,
                    r.value_data,
                    r.meaning,
                    r.verdict.as_str()
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn write_findings(&mut self, run_id: i64, findings: &[Finding], tagged: &[crate::guide::Target]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO findings (run_id, severity, category, title, detail, subject, count, action, fix, guide_profiles)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for f in findings {
                let targets = if f.category == "Link tagging" && !tagged.is_empty() {
                    crate::guide::encode(tagged)
                } else if f.fix.is_none() && !f.action.is_empty() {
                    crate::guide::encode(&crate::guide::resolve(
                        &tx, run_id, &f.category, f.subject.as_deref().unwrap_or_default(), &f.detail,
                    )?)
                } else {
                    "[]".to_string()
                };
                stmt.execute(params![
                    run_id,
                    f.severity.as_str(),
                    f.category,
                    f.title,
                    f.detail,
                    f.subject,
                    f.count,
                    f.action,
                    f.fix,
                    targets
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Apply classifications worked out by the analysis stage.
    pub fn classify_domains(&mut self, rows: &[(String, Option<String>, Option<String>, Option<String>)]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "UPDATE domains SET classification = ?2, tracker_owner = ?3, sensitive_category = ?4 WHERE host = ?1",
            )?;
            for (host, class, owner, sensitive) in rows {
                stmt.execute(params![host, class, owner, sensitive])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Record a fix that was carried out, and how to put it back.
    pub fn log_fix(
        &mut self,
        run_id: Option<i64>,
        kind: &str,
        subject: Option<String>,
        outcome: &crate::fix::Outcome,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO fix_log (applied_at, run_id, kind, subject, summary, details, undo)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                crate::util::now_ms(),
                run_id,
                kind,
                subject,
                outcome.summary,
                outcome.details.join("\n"),
                outcome.undo
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn mark_undone(&mut self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE fix_log SET undone_at = ?1 WHERE id = ?2",
            params![crate::util::now_ms(), id],
        )?;
        Ok(())
    }

    /// Delete scans and everything they recorded.
    ///
    /// The log of changes made is kept and only loses its link to the scan: it
    /// records what happened to this machine, not what a scan saw. Domains no
    /// remaining scan refers to go too, so the store does not keep growing a
    /// list of hosts from scans that no longer exist.
    pub fn delete_runs(&mut self, run_ids: &[i64]) -> Result<()> {
        if run_ids.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        for run_id in run_ids {
            for table in [
                "urls",
                "cookies",
                "storage_origins",
                "domain_activity",
                "extensions",
                "data_stores",
                "registry_settings",
                "findings",
                "scan_warnings",
            ] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE run_id = ?1"),
                    params![run_id],
                )?;
            }
            tx.execute(
                "UPDATE fix_log SET run_id = NULL WHERE run_id = ?1",
                params![run_id],
            )?;
            tx.execute("DELETE FROM scan_runs WHERE id = ?1", params![run_id])?;
        }
        tx.execute(
            "DELETE FROM domains WHERE NOT EXISTS
               (SELECT 1 FROM domain_activity a WHERE a.domain_id = domains.id)
             AND NOT EXISTS
               (SELECT 1 FROM cookies c WHERE c.domain_id = domains.id)
             AND NOT EXISTS
               (SELECT 1 FROM storage_origins s WHERE s.domain_id = domains.id)
             AND NOT EXISTS
               (SELECT 1 FROM urls u WHERE u.domain_id = domains.id)",
            [],
        )?;
        tx.commit()?;
        // The search index reads its rows from `urls`, so it has to be rebuilt
        // once some of them are gone.
        self.conn
            .execute_batch("INSERT INTO urls_fts(urls_fts) VALUES('rebuild')")?;
        self.domain_cache.clear();
        self.conn.execute_batch("VACUUM")?;
        Ok(())
    }

    /// Delete the full-URL detail table. Aggregates and findings are untouched.
    pub fn purge_urls(&mut self, run_id: Option<i64>) -> Result<usize> {
        let n = match run_id {
            Some(id) => self
                .conn
                .execute("DELETE FROM urls WHERE run_id = ?1", params![id])?,
            None => self.conn.execute("DELETE FROM urls", [])?,
        };
        // The index reads its rows from `urls`, so it has to be rebuilt once
        // those rows are gone; otherwise a search would hit missing content.
        self.conn
            .execute_batch("INSERT INTO urls_fts(urls_fts) VALUES('rebuild')")?;
        self.conn.execute_batch("VACUUM")?;
        Ok(n)
    }
}

fn min_opt(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    }
}

fn max_opt(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store in a throwaway file, deleted with the test.
    struct Temp(PathBuf);

    impl Temp {
        fn new(tag: &str) -> Temp {
            let dir = std::env::temp_dir().join(format!(
                "lookingglass-db-test-{tag}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Temp(dir)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Deleting a scan takes what that scan saw and nothing else: the other
    /// scan is untouched, the record of changes made survives it, and a domain
    /// no remaining scan mentions goes with it.
    #[test]
    fn deleting_a_scan_keeps_the_other_scan_and_the_record_of_changes() {
        let temp = Temp::new("delete");
        let mut store = Store::open(&temp.0.join("audit.db")).unwrap();

        let first = store.begin_run("test").unwrap();
        let gone = store.domain_id("only-in-first.test").unwrap();
        let shared = store.domain_id("in-both.test").unwrap();
        store.finish_run(first, 1, 0).unwrap();

        let second = store.begin_run("test").unwrap();
        store.finish_run(second, 1, 0).unwrap();

        for (run, domain) in [(first, gone), (first, shared), (second, shared)] {
            store
                .conn
                .execute(
                    "INSERT INTO cookies (run_id, profile_id, domain_id, name, path, is_secure,
                                          is_httponly, samesite, is_persistent)
                     VALUES (?1, 1, ?2, 'sid', '/', 0, 0, 'Lax', 1)",
                    params![run, domain],
                )
                .unwrap();
        }
        store
            .conn
            .execute(
                "INSERT INTO findings (run_id, severity, category, title, count)
                 VALUES (?1, 'high', 'Test', 'something', 1)",
                params![first],
            )
            .unwrap();
        store
            .log_fix(
                Some(first),
                "site_data",
                Some("in-both.test".into()),
                &crate::fix::Outcome {
                    summary: "cleared something".into(),
                    details: vec![],
                    undo: None,
                },
            )
            .unwrap();

        store.delete_runs(&[first]).unwrap();

        let runs: Vec<i64> = store
            .conn
            .prepare("SELECT id FROM scan_runs ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(runs, vec![second], "only the other scan is left");

        let cookies: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM cookies", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cookies, 1, "the deleted scan's cookies went with it");

        let findings: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))
            .unwrap();
        assert_eq!(findings, 0);

        // The change made is still on the record, and no longer points at a
        // scan that does not exist.
        let (count, run_id): (i64, Option<i64>) = store
            .conn
            .query_row(
                "SELECT COUNT(*), MAX(run_id) FROM fix_log WHERE summary = 'cleared something'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(run_id, None);

        // Hosts only that scan had seen are gone; the shared one stays.
        let hosts: Vec<String> = store
            .conn
            .prepare("SELECT host FROM domains ORDER BY host")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(hosts, vec!["in-both.test".to_string()]);
    }

    #[test]
    fn deleting_nothing_is_not_an_error() {
        let temp = Temp::new("empty");
        let mut store = Store::open(&temp.0.join("audit.db")).unwrap();
        store.delete_runs(&[]).unwrap();
        store.delete_runs(&[404]).unwrap();
    }
}
