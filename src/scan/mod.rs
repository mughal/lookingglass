//! Read-only collection from local browser profiles. Nothing in `scan` writes.
//!
//! Every scanner here opens files for reading only, and browser databases are
//! read through a throwaway copy (see `util::Snapshot`) so a running browser is
//! never disturbed. Nothing is modified, moved, or cleared.

pub mod cookies;
pub mod extensions;
pub mod history;
pub mod registry;
pub mod sensitive;
pub mod storage;

use anyhow::Result;
use rayon::prelude::*;

use crate::db::Store;
use crate::model::*;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Keep the full-URL detail table. Aggregates are written either way.
    pub keep_urls: bool,
    pub include_history: bool,
    pub include_cookies: bool,
    pub include_storage: bool,
    pub include_extensions: bool,
    pub include_registry: bool,
    /// Count items in password, card and autofill stores (counts only).
    pub include_data_stores: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            keep_urls: true,
            include_history: true,
            include_cookies: true,
            include_storage: true,
            include_extensions: true,
            include_registry: true,
            include_data_stores: true,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct ScanSummary {
    pub run_id: i64,
    pub profiles: usize,
    pub history_rows: usize,
    pub cookie_rows: usize,
    pub storage_rows: usize,
    pub extension_rows: usize,
    pub registry_rows: usize,
    pub findings: usize,
    pub warnings: usize,
    pub elapsed_ms: i64,
}

/// Collect one profile. Failures in one source never abort the others; they are
/// recorded as warnings and reported in the UI.
pub fn scan_profile(p: &Profile, opt: &ScanOptions) -> ProfileScan {
    let mut out = ProfileScan::default();

    let note = |out: &mut ProfileScan, source: &str, e: anyhow::Error| {
        out.warnings.push(Warning {
            profile: p.key.clone(),
            source: source.to_string(),
            message: format!("{e:#}"),
        });
    };

    if opt.include_history {
        match history::scan(p) {
            Ok(rows) => out.history = rows,
            Err(e) => note(&mut out, "history", e),
        }
    }
    if opt.include_cookies {
        match cookies::scan(p) {
            Ok(rows) => out.cookies = rows,
            Err(e) => note(&mut out, "cookies", e),
        }
    }
    if opt.include_storage {
        match storage::scan(p) {
            Ok(rows) => out.storage = rows,
            Err(e) => note(&mut out, "storage", e),
        }
    }
    if opt.include_extensions {
        match extensions::scan(p) {
            Ok(rows) => out.extensions = rows,
            Err(e) => note(&mut out, "extensions", e),
        }
    }
    if opt.include_data_stores {
        match sensitive::scan(p) {
            Ok(rows) => out.data_stores = rows,
            Err(e) => note(&mut out, "data stores", e),
        }
    }

    out
}

/// Full pass: discover profiles, read them in parallel, write the store,
/// classify domains, and record findings.
pub fn run(
    store: &mut Store,
    opt: &ScanOptions,
    progress: &(dyn Fn(String) + Send + Sync),
) -> Result<ScanSummary> {
    let t0 = crate::util::now_ms();
    let mut summary = ScanSummary::default();

    progress("Looking for browser profiles…".into());
    let profiles = crate::profiles::discover();
    summary.profiles = profiles.len();
    progress(format!("Found {} profile(s)", profiles.len()));

    let run_id = store.begin_run(env!("CARGO_PKG_VERSION"))?;
    summary.run_id = run_id;

    // Reading is IO-bound and independent per profile, so fan it out.
    let scans: Vec<(Profile, ProfileScan)> = profiles
        .par_iter()
        .map(|p| {
            progress(format!("Reading {}", p.key));
            let scan = scan_profile(p, opt);
            (p.clone(), scan)
        })
        .collect();

    for (p, scan) in &scans {
        summary.history_rows += scan.history.len();
        summary.cookie_rows += scan.cookies.len();
        summary.storage_rows += scan.storage.len();
        summary.extension_rows += scan.extensions.len();
        summary.warnings += scan.warnings.len();
        progress(format!("Storing {}", p.key));
        store.write_profile_scan(run_id, p, scan, opt.keep_urls)?;
    }

    if opt.include_registry {
        progress("Reading privacy-related registry values…".into());
        let rows = registry::scan();
        summary.registry_rows = rows.len();
        store.write_registry(run_id, &rows)?;
    }

    progress("Classifying domains…".into());
    let classified = crate::analysis::classify_all(store, run_id)?;
    store.classify_domains(&classified)?;

    progress("Working out findings…".into());
    // Without saved pages, compute the same totals before releasing the history.
    let mut tagged_profiles = Vec::new();
    let tagged = (!opt.keep_urls).then(|| {
        let mut hosts = std::collections::HashSet::new();
        let mut count = 0;
        for (profile, scan) in &scans {
            let before = count;
            for page in &scan.history {
                if !crate::analysis::tracking_params_in(&page.url).is_empty() {
                    hosts.insert(&page.host);
                    count += 1;
                }
            }
            if count > before {
                tagged_profiles.push(crate::guide::Target {
                    browser: profile.browser.clone(),
                    key: profile.key.clone(),
                    name: profile.display_name.clone().unwrap_or_default(),
                });
            }
        }
        (count, hosts.len() as i64)
    });
    let findings = crate::analysis::findings(store, run_id, tagged)?;
    summary.findings = findings.len();
    store.write_findings(run_id, &findings, &tagged_profiles)?;

    store.finish_run(run_id, summary.profiles, summary.warnings)?;
    summary.elapsed_ms = crate::util::now_ms() - t0;
    progress(format!("Done in {} ms", summary.elapsed_ms));

    Ok(summary)
}

/// Column names of a table, so a scanner can cope with schema drift between
/// browser versions instead of failing on a missing column.
pub fn table_columns(conn: &rusqlite::Connection, table: &str) -> Result<Vec<String>> {
    let sql = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&sql)?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(|c| c.ok())
        .collect();
    Ok(cols)
}

/// `host` of a URL, lowercased, with a leading `www.` kept as-is.
pub fn host_of(url_str: &str) -> Option<String> {
    let parsed = url::Url::parse(url_str).ok()?;
    match parsed.scheme() {
        "http" | "https" | "ftp" | "ws" | "wss" => {}
        _ => return None,
    }
    parsed.host_str().map(|h| h.trim_end_matches('.').to_lowercase())
}
