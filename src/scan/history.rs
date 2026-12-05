//! Browsing history: Chromium's `History` database and Firefox's `places.sqlite`.

use anyhow::{bail, Result};
use std::path::PathBuf;

use crate::model::{Family, HistoryRow, Profile};
use crate::scan::host_of;
use crate::util::{firefox_us_to_unix_ms, webkit_us_to_unix_ms, Snapshot};

pub fn scan(p: &Profile) -> Result<Vec<HistoryRow>> {
    match p.family {
        Family::Chromium => chromium(p),
        Family::Firefox => firefox(p),
    }
}

fn chromium(p: &Profile) -> Result<Vec<HistoryRow>> {
    let path: PathBuf = p.path.join("History");
    if !path.is_file() {
        return Ok(Vec::new());
    }

    let snap = Snapshot::take(&path)?;
    let conn = snap.open()?;

    // `urls` holds one row per distinct URL with a running visit count;
    // `visits` holds the individual visit times, which give us the first visit.
    let mut stmt = conn.prepare(
        "SELECT u.url, u.title, u.visit_count, u.last_visit_time, MIN(v.visit_time)
         FROM urls u LEFT JOIN visits v ON v.url = u.id
         WHERE u.visit_count > 0
         GROUP BY u.id",
    )?;

    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<i64>>(4)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (url, title, visit_count, last, first) = row?;
        let Some(host) = host_of(&url) else { continue };
        out.push(HistoryRow {
            url,
            host,
            title: title.filter(|t| !t.is_empty()),
            visit_count,
            last_visit: last.and_then(webkit_us_to_unix_ms),
            first_visit: first.and_then(webkit_us_to_unix_ms),
        });
    }
    Ok(out)
}

fn firefox(p: &Profile) -> Result<Vec<HistoryRow>> {
    let path = p.path.join("places.sqlite");
    if !path.is_file() {
        return Ok(Vec::new());
    }

    let snap = Snapshot::take(&path)?;
    let conn = snap.open()?;

    let cols = crate::scan::table_columns(&conn, "moz_places")?;
    if cols.is_empty() {
        bail!("places.sqlite has no moz_places table");
    }

    let mut stmt = conn.prepare(
        "SELECT p.url, p.title, p.visit_count, p.last_visit_date, MIN(v.visit_date)
         FROM moz_places p LEFT JOIN moz_historyvisits v ON v.place_id = p.id
         WHERE p.visit_count > 0
         GROUP BY p.id",
    )?;

    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<i64>>(4)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (url, title, visit_count, last, first) = row?;
        let Some(host) = host_of(&url) else { continue };
        out.push(HistoryRow {
            url,
            host,
            title: title.filter(|t| !t.is_empty()),
            visit_count,
            last_visit: last.and_then(firefox_us_to_unix_ms),
            first_visit: first.and_then(firefox_us_to_unix_ms),
        });
    }
    Ok(out)
}
