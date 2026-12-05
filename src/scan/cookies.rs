//! Cookie metadata.
//!
//! Only the shape of each cookie is read — host, name, path, flags, lifetime,
//! partition key. The `value` and `encrypted_value` columns are never selected,
//! so no cookie contents are read, decrypted, or stored.

use anyhow::Result;

use crate::model::{CookieRow, Family, Profile};
use crate::util::{unix_s_to_ms, webkit_us_to_unix_ms, Snapshot};

pub fn scan(p: &Profile) -> Result<Vec<CookieRow>> {
    match p.family {
        Family::Chromium => chromium(p),
        Family::Firefox => firefox(p),
    }
}

/// Pick a column if this browser version has it, else a literal NULL, so one
/// query works across Chromium versions that added and renamed columns.
fn pick(cols: &[String], want: &str) -> String {
    if cols.iter().any(|c| c == want) {
        want.to_string()
    } else {
        "NULL".to_string()
    }
}

fn chromium(p: &Profile) -> Result<Vec<CookieRow>> {
    // Newer Chromium keeps cookies under Network/; older versions in the profile root.
    let candidates = [p.path.join("Network").join("Cookies"), p.path.join("Cookies")];
    let Some(path) = candidates.into_iter().find(|c| c.is_file()) else {
        return Ok(Vec::new());
    };

    let snap = Snapshot::take(&path)?;
    let conn = snap.open()?;
    let cols = crate::scan::table_columns(&conn, "cookies")?;
    if cols.is_empty() {
        return Ok(Vec::new());
    }

    let sql = format!(
        "SELECT host_key, name, {path_c}, {secure}, {httponly}, {samesite}, {persistent}, {expires}, {partition}
         FROM cookies",
        path_c = pick(&cols, "path"),
        secure = pick(&cols, "is_secure"),
        httponly = pick(&cols, "is_httponly"),
        samesite = pick(&cols, "samesite"),
        persistent = pick(&cols, "is_persistent"),
        expires = pick(&cols, "expires_utc"),
        partition = pick(&cols, "top_frame_site_key"),
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<i64>>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, Option<i64>>(7)?,
            r.get::<_, Option<String>>(8)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (host_key, name, path_v, secure, httponly, samesite, persistent, expires, partition) =
            row?;
        // A leading dot means "and every subdomain"; keep the bare host for grouping.
        let host = host_key.trim_start_matches('.').to_lowercase();
        if host.is_empty() {
            continue;
        }
        let expires_at = expires.and_then(webkit_us_to_unix_ms);
        out.push(CookieRow {
            host,
            name,
            path: path_v,
            is_secure: secure.unwrap_or(0) != 0,
            is_httponly: httponly.unwrap_or(0) != 0,
            samesite: chromium_samesite(samesite),
            is_persistent: persistent.map(|v| v != 0).unwrap_or(expires_at.is_some()),
            expires_at,
            partition_key: partition.filter(|s| !s.is_empty()),
        });
    }
    Ok(out)
}

fn chromium_samesite(v: Option<i64>) -> String {
    match v {
        Some(0) => "None",
        Some(1) => "Lax",
        Some(2) => "Strict",
        Some(_) => "Unspecified",
        None => "Unknown",
    }
    .to_string()
}

fn firefox(p: &Profile) -> Result<Vec<CookieRow>> {
    let path = p.path.join("cookies.sqlite");
    if !path.is_file() {
        return Ok(Vec::new());
    }

    let snap = Snapshot::take(&path)?;
    let conn = snap.open()?;
    let cols = crate::scan::table_columns(&conn, "moz_cookies")?;
    if cols.is_empty() {
        return Ok(Vec::new());
    }

    let sql = format!(
        "SELECT host, name, {path_c}, {secure}, {httponly}, {samesite}, {expiry}, {origin_attrs}
         FROM moz_cookies",
        path_c = pick(&cols, "path"),
        secure = pick(&cols, "isSecure"),
        httponly = pick(&cols, "isHttpOnly"),
        samesite = pick(&cols, "sameSite"),
        expiry = pick(&cols, "expiry"),
        origin_attrs = pick(&cols, "originAttributes"),
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<i64>>(5)?,
            r.get::<_, Option<i64>>(6)?,
            r.get::<_, Option<String>>(7)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (host, name, path_v, secure, httponly, samesite, expiry, origin_attrs) = row?;
        let host = host.trim_start_matches('.').to_lowercase();
        if host.is_empty() {
            continue;
        }
        let expires_at = expiry.and_then(unix_s_to_ms);
        out.push(CookieRow {
            host,
            name,
            path: path_v,
            is_secure: secure.unwrap_or(0) != 0,
            is_httponly: httponly.unwrap_or(0) != 0,
            samesite: firefox_samesite(samesite),
            is_persistent: expires_at.is_some(),
            expires_at,
            // Firefox encodes total cookie protection state in originAttributes,
            // e.g. `^partitionKey=%28https%2Cexample.com%29`.
            partition_key: origin_attrs
                .as_deref()
                .and_then(partition_key_from_origin_attributes),
        });
    }
    Ok(out)
}

fn firefox_samesite(v: Option<i64>) -> String {
    match v {
        Some(0) => "None",
        Some(1) => "Lax",
        Some(2) => "Strict",
        Some(_) => "Unspecified",
        None => "Unknown",
    }
    .to_string()
}

fn partition_key_from_origin_attributes(attrs: &str) -> Option<String> {
    for part in attrs.split('^').flat_map(|s| s.split('&')) {
        if let Some(v) = part.strip_prefix("partitionKey=") {
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}
