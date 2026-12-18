//! Read queries shared by the desktop UI and the HTML export, so both show
//! exactly the same numbers.
//!
//! Each struct here mirrors one row of the store, whole. A few fields are not
//! shown by either front end today; they are kept so a view does not need
//! reshaping every time a column is added to a table or a report.
#![allow(dead_code)]

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, Clone, Default)]
pub struct RunInfo {
    pub id: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub tool_version: String,
    pub machine: String,
    pub profiles_scanned: i64,
    pub warnings: i64,
}

#[derive(Debug, Clone)]
pub struct DomainRow {
    pub host: String,
    pub classification: String,
    pub owner: String,
    pub sensitive: String,
    pub visits: i64,
    pub urls: i64,
    pub cookies: i64,
    pub storage_bytes: i64,
    pub storage_kinds: String,
    pub last_visit: Option<i64>,
}

impl DomainRow {
    /// A domain with state here but no visit of its own: embedded third party.
    pub fn is_third_party_only(&self) -> bool {
        self.visits == 0 && (self.cookies > 0 || self.storage_bytes > 0 || !self.storage_kinds.is_empty())
    }

    pub fn is_tracker(&self) -> bool {
        !matches!(self.classification.as_str(), "first_party" | "unknown" | "cdn" | "")
    }
}

#[derive(Debug, Clone)]
pub struct CookieView {
    pub host: String,
    pub name: String,
    pub samesite: String,
    pub secure: bool,
    pub httponly: bool,
    pub persistent: bool,
    pub expires_at: Option<i64>,
    pub partitioned: bool,
    pub owner: String,
    pub classification: String,
    pub profile: String,
}

#[derive(Debug, Clone)]
pub struct StorageView {
    pub origin: String,
    pub host: String,
    pub kind: String,
    pub size_bytes: i64,
    pub owner: String,
    pub classification: String,
    pub profile: String,
}

#[derive(Debug, Clone)]
pub struct ExtensionView {
    pub profile: String,
    pub name: String,
    pub version: String,
    pub enabled: Option<bool>,
    pub risk: i64,
    pub notes: String,
    pub permissions: String,
    pub host_permissions: String,
    pub ext_id: String,
}

#[derive(Debug, Clone)]
pub struct RegistryView {
    pub area: String,
    pub key_path: String,
    pub value_name: String,
    pub value_data: String,
    pub meaning: String,
    pub verdict: String,
}

#[derive(Debug, Clone)]
pub struct FindingView {
    pub targets: Vec<crate::guide::Target>,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub subject: String,
    pub count: i64,
    /// What the reader can do about it.
    pub action: String,
    /// The fix the tool can carry out, as JSON, when there is one.
    pub fix: String,
    /// True when this tool has already carried out this finding's fix since
    /// the scan was taken. The figures still show what the scan saw, so
    /// without this the advice would ask for something already done.
    pub handled: bool,
}

/// One fix that was carried out.
#[derive(Debug, Clone)]
pub struct FixLogView {
    pub id: i64,
    pub applied_at: Option<i64>,
    pub kind: String,
    pub subject: String,
    pub summary: String,
    pub details: String,
    /// Empty when this fix left no way back.
    pub undo: String,
    pub undone_at: Option<i64>,
}

/// One past scan with the headline numbers, for the history view.
#[derive(Debug, Clone, Default)]
pub struct RunTotals {
    pub info: RunInfo,
    pub domains: i64,
    pub visits: i64,
    pub cookies: i64,
    pub storage_bytes: i64,
    pub extensions: i64,
    pub findings: i64,
    pub high: i64,
    pub medium: i64,
}

#[derive(Debug, Clone)]
pub struct DataStoreView {
    pub profile: String,
    pub store: String,
    pub item_count: i64,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct ProfileView {
    pub browser: String,
    pub key: String,
    pub display_name: String,
    pub path: String,
    pub visits: i64,
    pub cookies: i64,
}

#[derive(Debug, Clone)]
pub struct WarningView {
    pub profile: String,
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct UrlRow {
    pub url: String,
    pub title: String,
    pub visits: i64,
    pub last_visit: Option<i64>,
    pub tracking_params: String,
}

/// The distinct advice behind the findings that matter, each step listed once.
///
/// Several findings end in the same step \u{2014} blocking third-party cookies answers
/// three of them \u{2014} and the per-domain findings differ only by the domain named
/// in them, so the subject is taken out before two actions are compared.
/// General advice is listed ahead of advice about one domain or one store.
pub fn top_actions(findings: &[FindingView], max: usize) -> Vec<&FindingView> {
    let mut candidates: Vec<&FindingView> = findings
        .iter()
        .filter(|f| {
            !f.action.is_empty()
                && !f.handled
                && matches!(f.severity.as_str(), "high" | "medium")
        })
        .collect();
    candidates.sort_by_key(|f| {
        (
            if f.severity == "high" { 0 } else { 1 },
            !f.subject.is_empty(),
            std::cmp::Reverse(f.count),
        )
    });

    let mut seen: Vec<String> = Vec::new();
    let mut out: Vec<&FindingView> = Vec::new();
    for f in candidates {
        let key = if f.subject.is_empty() {
            f.action.clone()
        } else {
            f.action.replace(&f.subject, "")
        };
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push(f);
        if out.len() == max {
            break;
        }
    }
    out
}

/// One page the full-text index matched.
#[derive(Debug, Clone)]
pub struct UrlHit {
    pub url: String,
    pub title: String,
    pub host: String,
    pub visits: i64,
    pub last_visit: Option<i64>,
    pub tracking_params: String,
}

/// Turn what someone typed into an FTS5 query.
///
/// Typed text is not query syntax: a stray quote or a bare `OR` would be a
/// syntax error, and `AND`/`NEAR` would quietly mean something the person did
/// not ask for. So every word is reduced to its letters and digits, quoted as
/// a literal, and given a trailing `*` so a word matches as you type it.
/// Words are joined with AND: every one of them has to appear.
pub fn fts_query(text: &str) -> Option<String> {
    let mut terms: Vec<String> = Vec::new();
    for word in text.split(|c: char| !c.is_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        terms.push(format!("\"{}\"*", word.to_lowercase()));
    }
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" AND "))
    }
}

/// Pages in one scan whose title or URL matches, best match first.
///
/// Only runs against scans that kept their URLs; after `purge-urls` there is
/// nothing to search, which the caller reports rather than treating as empty.
pub fn search_urls(
    conn: &Connection,
    run_id: i64,
    text: &str,
    limit: usize,
) -> Result<Vec<UrlHit>> {
    let Some(query) = fts_query(text) else {
        return Ok(Vec::new());
    };
    let mut stmt = conn.prepare(
        "SELECT u.url, COALESCE(u.title, ''), COALESCE(d.host, ''), u.visit_count,
                u.last_visit, COALESCE(u.tracking_params, '')
         FROM urls_fts f
         JOIN urls u ON u.id = f.rowid
         JOIN domains d ON d.id = u.domain_id
         WHERE urls_fts MATCH ?1 AND u.run_id = ?2
         ORDER BY bm25(urls_fts, 8.0, 1.0), u.visit_count DESC
         LIMIT ?3",
    )?;
    let rows = stmt
        .query_map(params![query, run_id, limit as i64], |r| {
            Ok(UrlHit {
                url: r.get(0)?,
                title: r.get(1)?,
                host: r.get(2)?,
                visits: r.get(3)?,
                last_visit: r.get(4)?,
                tracking_params: r.get(5)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

pub fn run_info(conn: &Connection, run_id: i64) -> Result<RunInfo> {
    let info = conn.query_row(
        "SELECT id, started_at, finished_at, tool_version, COALESCE(machine, ''), profiles_scanned, warnings
         FROM scan_runs WHERE id = ?1",
        params![run_id],
        |r| {
            Ok(RunInfo {
                id: r.get(0)?,
                started_at: r.get(1)?,
                finished_at: r.get(2)?,
                tool_version: r.get(3)?,
                machine: r.get(4)?,
                profiles_scanned: r.get(5)?,
                warnings: r.get(6)?,
            })
        },
    )?;
    Ok(info)
}

pub fn all_runs(conn: &Connection) -> Result<Vec<RunInfo>> {
    let mut stmt = conn.prepare(
        "SELECT id, started_at, finished_at, tool_version, COALESCE(machine, ''), profiles_scanned, warnings
         FROM scan_runs ORDER BY id DESC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(RunInfo {
                id: r.get(0)?,
                started_at: r.get(1)?,
                finished_at: r.get(2)?,
                tool_version: r.get(3)?,
                machine: r.get(4)?,
                profiles_scanned: r.get(5)?,
                warnings: r.get(6)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

pub fn domains(conn: &Connection, run_id: i64) -> Result<Vec<DomainRow>> {
    let mut stmt = conn.prepare(
        "SELECT d.host,
                COALESCE(d.classification, ''),
                COALESCE(d.tracker_owner, ''),
                COALESCE(d.sensitive_category, ''),
                COALESCE(a.visits, 0),
                COALESCE(a.urls, 0),
                COALESCE(c.n, 0),
                COALESCE(s.bytes, 0),
                COALESCE(s.kinds, ''),
                a.last_visit
         FROM domains d
         LEFT JOIN (SELECT domain_id, SUM(visit_count) AS visits, SUM(url_count) AS urls,
                           MAX(last_visit) AS last_visit
                    FROM domain_activity WHERE run_id = ?1 GROUP BY domain_id) a ON a.domain_id = d.id
         LEFT JOIN (SELECT domain_id, COUNT(*) AS n
                    FROM cookies WHERE run_id = ?1 GROUP BY domain_id) c ON c.domain_id = d.id
         LEFT JOIN (SELECT domain_id, SUM(size_bytes) AS bytes, GROUP_CONCAT(DISTINCT kind) AS kinds
                    FROM storage_origins WHERE run_id = ?1 GROUP BY domain_id) s ON s.domain_id = d.id
         WHERE a.domain_id IS NOT NULL OR c.domain_id IS NOT NULL OR s.domain_id IS NOT NULL
         ORDER BY COALESCE(a.visits, 0) DESC, COALESCE(s.bytes, 0) DESC",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok(DomainRow {
                host: r.get(0)?,
                classification: r.get(1)?,
                owner: r.get(2)?,
                sensitive: r.get(3)?,
                visits: r.get(4)?,
                urls: r.get(5)?,
                cookies: r.get(6)?,
                storage_bytes: r.get(7)?,
                storage_kinds: r.get(8)?,
                last_visit: r.get(9)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

pub fn cookies(conn: &Connection, run_id: i64) -> Result<Vec<CookieView>> {
    let mut stmt = conn.prepare(
        "SELECT d.host, c.name, COALESCE(c.samesite, ''), c.is_secure, c.is_httponly,
                c.is_persistent, c.expires_at, c.partition_key,
                COALESCE(d.tracker_owner, ''), COALESCE(d.classification, ''), p.profile_key
         FROM cookies c
         JOIN domains d ON d.id = c.domain_id
         JOIN profiles p ON p.id = c.profile_id
         WHERE c.run_id = ?1
         ORDER BY d.host, c.name",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok(CookieView {
                host: r.get(0)?,
                name: r.get(1)?,
                samesite: r.get(2)?,
                secure: r.get::<_, i64>(3)? != 0,
                httponly: r.get::<_, i64>(4)? != 0,
                persistent: r.get::<_, i64>(5)? != 0,
                expires_at: r.get(6)?,
                partitioned: r.get::<_, Option<String>>(7)?.is_some(),
                owner: r.get(8)?,
                classification: r.get(9)?,
                profile: r.get(10)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

pub fn storage(conn: &Connection, run_id: i64) -> Result<Vec<StorageView>> {
    let mut stmt = conn.prepare(
        "SELECT s.origin, d.host, s.kind, s.size_bytes,
                COALESCE(d.tracker_owner, ''), COALESCE(d.classification, ''), p.profile_key
         FROM storage_origins s
         JOIN domains d ON d.id = s.domain_id
         JOIN profiles p ON p.id = s.profile_id
         WHERE s.run_id = ?1
         ORDER BY s.size_bytes DESC",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok(StorageView {
                origin: r.get(0)?,
                host: r.get(1)?,
                kind: r.get(2)?,
                size_bytes: r.get(3)?,
                owner: r.get(4)?,
                classification: r.get(5)?,
                profile: r.get(6)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

pub fn extensions(conn: &Connection, run_id: i64) -> Result<Vec<ExtensionView>> {
    let mut stmt = conn.prepare(
        "SELECT p.profile_key, COALESCE(e.name, ''), COALESCE(e.version, ''), e.enabled,
                e.risk, COALESCE(e.risk_notes, ''), COALESCE(e.permissions, ''),
                COALESCE(e.host_permissions, ''), e.ext_id
         FROM extensions e JOIN profiles p ON p.id = e.profile_id
         WHERE e.run_id = ?1
         ORDER BY e.risk DESC, e.name",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok(ExtensionView {
                profile: r.get(0)?,
                name: r.get(1)?,
                version: r.get(2)?,
                enabled: r.get::<_, Option<i64>>(3)?.map(|v| v != 0),
                risk: r.get(4)?,
                notes: r.get(5)?,
                permissions: r.get(6)?,
                host_permissions: r.get(7)?,
                ext_id: r.get(8)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

pub fn registry(conn: &Connection, run_id: i64) -> Result<Vec<RegistryView>> {
    let mut stmt = conn.prepare(
        "SELECT area, key_path, value_name, COALESCE(value_data, '(not set)'),
                COALESCE(meaning, ''), COALESCE(verdict, '')
         FROM registry_settings WHERE run_id = ?1
         ORDER BY CASE verdict WHEN 'attention' THEN 0 WHEN 'ok' THEN 1 WHEN 'info' THEN 2 ELSE 3 END,
                  area, value_name",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok(RegistryView {
                area: r.get(0)?,
                key_path: r.get(1)?,
                value_name: r.get(2)?,
                value_data: r.get(3)?,
                meaning: r.get(4)?,
                verdict: r.get(5)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

pub fn findings(conn: &Connection, run_id: i64) -> Result<Vec<FindingView>> {
    let mut stmt = conn.prepare(
        "SELECT severity, category, title, COALESCE(detail, ''), COALESCE(subject, ''), count,
                COALESCE(action, ''), COALESCE(fix, ''), guide_profiles
         FROM findings WHERE run_id = ?1
         ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END,
                  -- The line that sums a group comes before the hosts in it,
                  -- so the list reads as a summary and then its detail.
                  CASE WHEN COALESCE(subject, '') = '' THEN 0 ELSE 1 END,
                  count DESC",
    )?;
    let mut rows: Vec<FindingView> = stmt
        .query_map(params![run_id], |r| {
            let snapshot: Option<String> = r.get(8)?;
            let mut f = FindingView {
                targets: Vec::new(),
                severity: r.get(0)?,
                category: r.get(1)?,
                title: r.get(2)?,
                detail: r.get(3)?,
                subject: r.get(4)?,
                count: r.get(5)?,
                action: r.get(6)?,
                fix: r.get(7)?,
                handled: false,
            };
            if !f.action.is_empty() && f.fix.is_empty() {
                f.targets = match snapshot {
                    Some(json) => crate::guide::decode(&json),
                    None => crate::guide::resolve(conn, run_id, &f.category, &f.subject, &f.detail).unwrap_or_default(),
                };
            }
            Ok(f)
        })?
        .filter_map(|r| r.ok())
        .collect();

    // Mark the ones already dealt with. A fix counts for this scan only if it
    // happened after the scan was taken and has not been undone.
    let done = fixes_since_scan(conn, run_id).unwrap_or_default();
    if !done.is_empty() {
        for f in rows.iter_mut() {
            if let Some(fix) = crate::fix::Fix::parse(&f.fix) {
                let key = (fix.kind().to_string(), fix.subject().unwrap_or_default());
                f.handled = done.contains(&key);
            }
        }
    }
    Ok(rows)
}

/// Fixes carried out since a scan was taken, as (kind, subject) pairs, with
/// anything undone left out.
fn fixes_since_scan(conn: &Connection, run_id: i64) -> Result<Vec<(String, String)>> {
    let mut stmt = conn.prepare(
        "SELECT kind, COALESCE(subject, '') FROM fix_log
         WHERE undone_at IS NULL
           AND applied_at >= COALESCE((SELECT started_at FROM scan_runs WHERE id = ?1), 0)",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

/// Every scan with its headline numbers, newest first.
///
/// The per-run counts are correlated subqueries, which SQLite answers from the
/// `run_id` indexes; the distinct-domain count cannot be, because a domain may
/// appear in any of three tables, so it is one grouped union query.
pub fn run_totals(conn: &Connection) -> Result<Vec<RunTotals>> {
    let mut domains: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT run_id, COUNT(*) FROM (
                 SELECT DISTINCT run_id, domain_id FROM domain_activity
                 UNION
                 SELECT DISTINCT run_id, domain_id FROM cookies
                 UNION
                 SELECT DISTINCT run_id, domain_id FROM storage_origins
             ) GROUP BY run_id",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows.flatten() {
            domains.insert(row.0, row.1);
        }
    }

    let mut stmt = conn.prepare(
        "SELECT r.id, r.started_at, r.finished_at, r.tool_version, COALESCE(r.machine, ''),
                r.profiles_scanned, r.warnings,
                (SELECT COALESCE(SUM(visit_count), 0) FROM domain_activity a WHERE a.run_id = r.id),
                (SELECT COUNT(*) FROM cookies c WHERE c.run_id = r.id),
                (SELECT COALESCE(SUM(size_bytes), 0) FROM storage_origins s WHERE s.run_id = r.id),
                (SELECT COUNT(*) FROM extensions e WHERE e.run_id = r.id),
                (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id),
                (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id AND f.severity = 'high'),
                (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id AND f.severity = 'medium')
         FROM scan_runs r
         ORDER BY r.id DESC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            Ok(RunTotals {
                info: RunInfo {
                    id,
                    started_at: r.get(1)?,
                    finished_at: r.get(2)?,
                    tool_version: r.get(3)?,
                    machine: r.get(4)?,
                    profiles_scanned: r.get(5)?,
                    warnings: r.get(6)?,
                },
                domains: 0,
                visits: r.get(7)?,
                cookies: r.get(8)?,
                storage_bytes: r.get(9)?,
                extensions: r.get(10)?,
                findings: r.get(11)?,
                high: r.get(12)?,
                medium: r.get(13)?,
            })
        })?
        .filter_map(|r| r.ok())
        .map(|mut t| {
            t.domains = domains.get(&t.info.id).copied().unwrap_or(0);
            t
        })
        .collect();
    Ok(rows)
}

pub fn data_stores(conn: &Connection, run_id: i64) -> Result<Vec<DataStoreView>> {
    let mut stmt = conn.prepare(
        "SELECT p.profile_key, s.store, s.item_count, COALESCE(s.note, '')
         FROM data_stores s JOIN profiles p ON p.id = s.profile_id
         WHERE s.run_id = ?1 ORDER BY s.item_count DESC",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok(DataStoreView {
                profile: r.get(0)?,
                store: r.get(1)?,
                item_count: r.get(2)?,
                note: r.get(3)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

pub fn profiles(conn: &Connection, run_id: i64) -> Result<Vec<ProfileView>> {
    let mut stmt = conn.prepare(
        "SELECT p.browser, p.profile_key, COALESCE(p.display_name, ''), p.path,
                COALESCE((SELECT SUM(visit_count) FROM domain_activity a
                          WHERE a.run_id = ?1 AND a.profile_id = p.id), 0),
                COALESCE((SELECT COUNT(*) FROM cookies c
                          WHERE c.run_id = ?1 AND c.profile_id = p.id), 0)
         FROM profiles p
         ORDER BY p.browser, p.profile_key",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok(ProfileView {
                browser: r.get(0)?,
                key: r.get(1)?,
                display_name: r.get(2)?,
                path: r.get(3)?,
                visits: r.get(4)?,
                cookies: r.get(5)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

pub fn warnings(conn: &Connection, run_id: i64) -> Result<Vec<WarningView>> {
    let mut stmt = conn.prepare(
        "SELECT COALESCE(profile, ''), COALESCE(source, ''), COALESCE(message, '')
         FROM scan_warnings WHERE run_id = ?1 ORDER BY profile, source",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok(WarningView {
                profile: r.get(0)?,
                source: r.get(1)?,
                message: r.get(2)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

/// The full-URL drill-down for one domain, if the detail table was kept.
pub fn urls_for_host(conn: &Connection, run_id: i64, host: &str) -> Result<Vec<UrlRow>> {
    let mut stmt = conn.prepare(
        "SELECT u.url, COALESCE(u.title, ''), u.visit_count, u.last_visit,
                COALESCE(u.tracking_params, '')
         FROM urls u JOIN domains d ON d.id = u.domain_id
         WHERE u.run_id = ?1 AND d.host = ?2
         ORDER BY u.visit_count DESC
         LIMIT 2000",
    )?;
    let rows = stmt
        .query_map(params![run_id, host], |r| {
            Ok(UrlRow {
                url: r.get(0)?,
                title: r.get(1)?,
                visits: r.get(2)?,
                last_visit: r.get(3)?,
                tracking_params: r.get(4)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

/// Fixes that were carried out, most recent first.
pub fn applied_fixes(conn: &Connection, limit: usize) -> Result<Vec<FixLogView>> {
    let mut stmt = conn.prepare(
        "SELECT id, applied_at, kind, COALESCE(subject, ''), summary, COALESCE(details, ''),
                COALESCE(undo, ''), undone_at
         FROM fix_log ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit as i64], |r| {
            Ok(FixLogView {
                id: r.get(0)?,
                applied_at: r.get(1)?,
                kind: r.get(2)?,
                subject: r.get(3)?,
                summary: r.get(4)?,
                details: r.get(5)?,
                undo: r.get(6)?,
                undone_at: r.get(7)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

/// One applied fix by id, for undoing it.
pub fn applied_fix(conn: &Connection, id: i64) -> Result<Option<FixLogView>> {
    let row = conn
        .query_row(
            "SELECT id, applied_at, kind, COALESCE(subject, ''), summary, COALESCE(details, ''),
                    COALESCE(undo, ''), undone_at
             FROM fix_log WHERE id = ?1",
            params![id],
            |r| {
                Ok(FixLogView {
                    id: r.get(0)?,
                    applied_at: r.get(1)?,
                    kind: r.get(2)?,
                    subject: r.get(3)?,
                    summary: r.get(4)?,
                    details: r.get(5)?,
                    undo: r.get(6)?,
                    undone_at: r.get(7)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

/// Whether this run kept any full URLs at all.
pub fn url_count(conn: &Connection, run_id: i64) -> Result<i64> {
    let n = conn.query_row(
        "SELECT COUNT(*) FROM urls WHERE run_id = ?1",
        params![run_id],
        |r| r.get(0),
    )?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_text_becomes_a_prefix_query() {
        assert_eq!(fts_query("bank"), Some("\"bank\"*".to_string()));
        assert_eq!(
            fts_query("Health Insurance"),
            Some("\"health\"* AND \"insurance\"*".to_string())
        );
    }

    #[test]
    fn query_syntax_in_the_box_is_not_query_syntax() {
        // A quote, an operator or a bare parenthesis would be a syntax error
        // against FTS5; they come back as ordinary words.
        assert_eq!(
            fts_query("\"drop OR (table)"),
            Some("\"drop\"* AND \"or\"* AND \"table\"*".to_string())
        );
        assert_eq!(fts_query("web.facebook.com"), Some("\"web\"* AND \"facebook\"* AND \"com\"*".to_string()));
    }

    #[test]
    fn nothing_searchable_is_no_query() {
        assert_eq!(fts_query("   "), None);
        assert_eq!(fts_query("*?!"), None);
    }

    #[test]
    fn search_finds_a_page_by_title_or_url() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE domains (id INTEGER PRIMARY KEY, host TEXT);
             CREATE TABLE urls (id INTEGER PRIMARY KEY, run_id INTEGER, profile_id INTEGER,
                 domain_id INTEGER, url TEXT, title TEXT, visit_count INTEGER, last_visit INTEGER,
                 tracking_params TEXT);
             CREATE VIRTUAL TABLE urls_fts USING fts5(title, url, content='urls',
                 content_rowid='id', tokenize=\"unicode61 remove_diacritics 2\");
             INSERT INTO domains VALUES (1, 'example.test');
             INSERT INTO urls VALUES (1, 7, 1, 1, 'https://example.test/loans', 'Personal loan rates', 3, NULL, NULL);
             INSERT INTO urls VALUES (2, 7, 1, 1, 'https://example.test/cats', 'Cat pictures', 9, NULL, NULL);
             INSERT INTO urls_fts(rowid, title, url) SELECT id, title, url FROM urls;",
        )
        .unwrap();

        let by_title = search_urls(&conn, 7, "loan", 10).unwrap();
        assert_eq!(by_title.len(), 1);
        assert_eq!(by_title[0].url, "https://example.test/loans");

        let by_url = search_urls(&conn, 7, "cats", 10).unwrap();
        assert_eq!(by_url.len(), 1);
        assert_eq!(by_url[0].title, "Cat pictures");

        // A different scan holds none of these rows.
        assert!(search_urls(&conn, 8, "loan", 10).unwrap().is_empty());
        // And an empty box asks nothing.
        assert!(search_urls(&conn, 7, "  ", 10).unwrap().is_empty());
    }

    /// The figures on screen belong to the scan, so a finding stays in the list
    /// after its fix is carried out. It has to say so, and it must not be asked
    /// for a second time.
    #[test]
    fn a_finding_whose_fix_was_carried_out_is_not_asked_for_again() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE scan_runs (id INTEGER PRIMARY KEY, started_at INTEGER);
            CREATE TABLE findings (id INTEGER PRIMARY KEY, run_id INTEGER, severity TEXT,
                category TEXT, title TEXT, detail TEXT, subject TEXT, count INTEGER,
                action TEXT, fix TEXT, guide_profiles TEXT);
            CREATE TABLE fix_log (id INTEGER PRIMARY KEY, applied_at INTEGER, run_id INTEGER,
                kind TEXT, subject TEXT, summary TEXT, details TEXT, undo TEXT, undone_at INTEGER);

            INSERT INTO scan_runs VALUES (5, 1000);
            INSERT INTO findings (run_id, severity, category, title, subject, count, action, fix)
            VALUES
              (5, 'high', 'Unaccounted site storage', 'a.test keeps data', 'a.test', 30,
               'Clear a.test', '{"kind":"site_data","host":"a.test"}'),
              (5, 'high', 'Unaccounted site storage', 'b.test keeps data', 'b.test', 20,
               'Clear b.test', '{"kind":"site_data","host":"b.test"}'),
              (5, 'medium', 'Third-party state', 'cookies from sites you never visited', '', 10,
               'Block third-party cookies', '{"kind":"third_party_cookies"}');

            -- Carried out after the scan: that one is done.
            INSERT INTO fix_log (applied_at, kind, subject, summary)
            VALUES (2000, 'site_data', 'a.test', 'cleared a.test');
            -- Carried out before the scan, so this scan saw what came back.
            INSERT INTO fix_log (applied_at, kind, subject, summary)
            VALUES (500, 'site_data', 'b.test', 'cleared b.test');
            -- Carried out and then undone, so it does not count at all.
            INSERT INTO fix_log (applied_at, kind, subject, summary, undone_at)
            VALUES (2000, 'third_party_cookies', NULL, 'deleted them', 2500);
            "#,
        )
        .unwrap();

        let found = findings(&conn, 5).unwrap();
        let one = |t: &str| {
            found
                .iter()
                .find(|f| f.title.starts_with(t))
                .expect("finding")
        };
        assert!(one("a.test").handled);
        assert!(!one("b.test").handled, "the scan saw it come back");
        assert!(!one("cookies").handled, "it was put back");

        // The advice asks for the two that are still outstanding, and says
        // nothing about the one already done.
        let steps = top_actions(&found, 5);
        assert_eq!(steps.len(), 2);
        assert!(steps.iter().all(|s| s.subject != "a.test"));
    }
}
