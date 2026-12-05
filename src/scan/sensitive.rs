//! How much sensitive data each profile keeps on disk — as counts.
//!
//! This answers "is sensitive data stored here?" without the tool ever reading
//! the data itself. Queries are `COUNT(*)` only; no column holding a password,
//! card number, address or form value is ever selected, and nothing is decrypted.

use anyhow::Result;
use std::path::Path;

use crate::model::{DataStoreCount, Family, Profile};
use crate::util::Snapshot;

pub fn scan(p: &Profile) -> Result<Vec<DataStoreCount>> {
    match p.family {
        Family::Chromium => Ok(chromium(p)),
        Family::Firefox => Ok(firefox(p)),
    }
}

/// `COUNT(*)` for a table, or `None` when this browser version lacks it.
fn count_rows(conn: &rusqlite::Connection, table: &str) -> Option<i64> {
    let cols = crate::scan::table_columns(conn, table).ok()?;
    if cols.is_empty() {
        return None;
    }
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .ok()
}

fn open(path: &Path) -> Option<(Snapshot, rusqlite::Connection)> {
    if !path.is_file() {
        return None;
    }
    let snap = Snapshot::take(path).ok()?;
    let conn = snap.open().ok()?;
    Some((snap, conn))
}

fn chromium(p: &Profile) -> Vec<DataStoreCount> {
    let mut out = Vec::new();

    if let Some((_s, conn)) = open(&p.path.join("Login Data")) {
        if let Some(n) = count_rows(&conn, "logins") {
            out.push(DataStoreCount {
                store: "saved_passwords".into(),
                item_count: n,
                note: "Kept in the profile's \"Login Data\" file and encrypted with a key tied to \
                       your Windows account, so any program running as you can read them. This \
                       scan counted the rows and read no credentials."
                    .into(),
            });
        }
    }

    if let Some((_s, conn)) = open(&p.path.join("Web Data")) {
        // Card storage moved tables across versions; report whichever exists.
        // `local_stored_cvc` is a side table for cards already counted, so it is
        // left out rather than counted twice.
        let cards = ["credit_cards", "masked_credit_cards"]
            .iter()
            .filter_map(|t| count_rows(&conn, t))
            .sum::<i64>();
        if cards > 0 {
            out.push(DataStoreCount {
                store: "saved_cards".into(),
                item_count: cards,
                note: "Payment details saved for autofill, in the profile's \"Web Data\" file. \
                       Counted only; no card data was read."
                    .into(),
            });
        }

        let addresses = ["local_addresses", "autofill_profiles", "addresses"]
            .iter()
            .filter_map(|t| count_rows(&conn, t))
            .sum::<i64>();
        if addresses > 0 {
            out.push(DataStoreCount {
                store: "saved_addresses".into(),
                item_count: addresses,
                note: "Names, addresses and phone numbers saved for autofill.".into(),
            });
        }

        if let Some(n) = count_rows(&conn, "autofill") {
            if n > 0 {
                out.push(DataStoreCount {
                    store: "autofill_entries".into(),
                    item_count: n,
                    note: "Remembered form field values. These accumulate quietly and can include \
                           anything you have typed into a form."
                        .into(),
                });
            }
        }
    }

    if let Some((_s, conn)) = open(&p.path.join("History")) {
        if let Some(n) = count_rows(&conn, "downloads") {
            if n > 0 {
                out.push(DataStoreCount {
                    store: "download_records".into(),
                    item_count: n,
                    note: "Download history, including the local path each file was saved to."
                        .into(),
                });
            }
        }
    }

    // Whether the profile is signed in to browser sync, which copies much of
    // the above to the vendor's servers. No account identifier is read.
    if let Ok(text) = std::fs::read_to_string(p.path.join("Preferences")) {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
            let synced = json
                .pointer("/sync/has_setup_completed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if synced {
                out.push(DataStoreCount {
                    store: "sync_enabled".into(),
                    item_count: 1,
                    note: "This profile has browser sync set up, so history, bookmarks and saved \
                           passwords are also held by the browser vendor."
                        .into(),
                });
            }
        }
    }

    out
}

fn firefox(p: &Profile) -> Vec<DataStoreCount> {
    let mut out = Vec::new();

    // logins.json holds encrypted entries; we count the array only.
    if let Ok(text) = std::fs::read_to_string(p.path.join("logins.json")) {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
            let n = json
                .get("logins")
                .and_then(|v| v.as_array())
                .map(|a| a.len() as i64)
                .unwrap_or(0);
            if n > 0 {
                out.push(DataStoreCount {
                    store: "saved_passwords".into(),
                    item_count: n,
                    note: "Stored in logins.json, decryptable with key4.db unless a primary \
                           password is set. Counted only; no credentials were read."
                        .into(),
                });
            }
        }
    }

    if let Some((_s, conn)) = open(&p.path.join("formhistory.sqlite")) {
        if let Some(n) = count_rows(&conn, "moz_formhistory") {
            if n > 0 {
                out.push(DataStoreCount {
                    store: "autofill_entries".into(),
                    item_count: n,
                    note: "Remembered form field values in formhistory.sqlite.".into(),
                });
            }
        }
    }

    if let Some((_s, conn)) = open(&p.path.join("places.sqlite")) {
        // Firefox records downloads as annotations on history entries.
        let n: Option<i64> = conn
            .query_row(
                "SELECT COUNT(*) FROM moz_annos a JOIN moz_anno_attributes t ON t.id = a.anno_attribute_id
                 WHERE t.name = 'downloads/destinationFileURI'",
                [],
                |r| r.get(0),
            )
            .ok();
        if let Some(n) = n {
            if n > 0 {
                out.push(DataStoreCount {
                    store: "download_records".into(),
                    item_count: n,
                    note: "Download history, including the local path each file was saved to."
                        .into(),
                });
            }
        }
    }

    out
}
