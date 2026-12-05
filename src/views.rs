//! Read queries shared by the desktop UI and the HTML export, so both show
//! exactly the same numbers.
//!
//! Each struct here mirrors one row of the store, whole. A few fields are not
//! shown by either front end today; they are kept so a view does not need
//! reshaping every time a column is added to a table or a report.
#![allow(dead_code)]

use anyhow::Result;
use rusqlite::{params, Connection};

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
    pub severity: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub subject: String,
    pub count: i64,
    /// What the reader can do about it. Advice only — nothing here acts.
    pub action: String,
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
        .filter(|f| !f.action.is_empty() && matches!(f.severity.as_str(), "high" | "medium"))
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
                COALESCE(action, '')
         FROM findings WHERE run_id = ?1
         ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END,
                  count DESC",
    )?;
    let rows = stmt
        .query_map(params![run_id], |r| {
            Ok(FindingView {
                severity: r.get(0)?,
                category: r.get(1)?,
                title: r.get(2)?,
                detail: r.get(3)?,
                subject: r.get(4)?,
                count: r.get(5)?,
                action: r.get(6)?,
            })
        })?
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

/// Whether this run kept any full URLs at all.
pub fn url_count(conn: &Connection, run_id: i64) -> Result<i64> {
    let n = conn.query_row(
        "SELECT COUNT(*) FROM urls WHERE run_id = ?1",
        params![run_id],
        |r| r.get(0),
    )?;
    Ok(n)
}
