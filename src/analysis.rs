//! Turns collected rows into findings: who is tracking, what survives a cookie
//! clear, and which local stores hold sensitive data.
//!
//! Every judgement here is a heuristic over local evidence. Nothing is sent
//! anywhere, and no finding changes a setting — the tool only reports.

use anyhow::Result;
use rusqlite::params;
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::db::Store;
use crate::model::{ExtensionRow, Finding, Severity};

const TRACKERS_TSV: &str = include_str!("../data/trackers.tsv");

/// Query parameters whose only job is to carry an identity between sites.
const TRACKING_PARAMS: &[&str] = &[
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
    "gclid", "gbraid", "wbraid", "dclid", "gclsrc", "gad_source",
    "fbclid", "igshid", "igsh", "twclid", "ttclid", "li_fat_id", "epik",
    "msclkid", "yclid", "mc_eid", "mc_cid", "_hsenc", "_hsmi", "hsa_cam",
    "s_kwcid", "ef_id", "vero_id", "oly_enc_id", "oly_anon_id", "mkt_tok",
    "icid", "irclickid", "rb_clickid", "sc_cid", "wickedid", "cjevent",
];

struct Tracker {
    owner: &'static str,
    category: &'static str,
}

fn tracker_table() -> &'static HashMap<&'static str, Tracker> {
    static TABLE: OnceLock<HashMap<&'static str, Tracker>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut map = HashMap::new();
        for line in TRACKERS_TSV.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split('\t');
            let (Some(host), Some(owner), Some(category)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            map.insert(host, Tracker { owner, category });
        }
        map
    })
}

/// Registrable domain (eTLD+1) using the compiled-in public suffix list.
pub fn etld1(host: &str) -> Option<String> {
    psl::domain_str(host).map(|d| d.to_string())
}

/// Known tracking parameters present in a URL's query string.
pub fn tracking_params_in(url: &str) -> Vec<String> {
    let Ok(parsed) = url::Url::parse(url) else {
        return Vec::new();
    };
    let mut found: Vec<String> = parsed
        .query_pairs()
        .map(|(k, _)| k.to_ascii_lowercase())
        .filter(|k| TRACKING_PARAMS.contains(&k.as_str()))
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Sensitive-category guess from the domain's own words. Deliberately
/// conservative: whole-token matches only, so `medium.com` is not "medical".
fn sensitive_category(host: &str) -> Option<&'static str> {
    const GROUPS: &[(&str, &[&str])] = &[
        ("health", &["health", "clinic", "hospital", "pharmacy", "medical", "medicine", "patient", "therapy", "psychiatry", "psychology", "mental", "cancer", "diabetes", "fertility", "pregnancy", "abortion", "hiv", "rehab", "addiction"]),
        ("finance", &["bank", "banking", "credit", "loan", "loans", "mortgage", "invest", "investing", "broker", "brokerage", "trading", "tax", "taxes", "insurance", "payday", "debt", "crypto", "wallet"]),
        ("adult", &["porn", "xxx", "adult", "nsfw", "escort", "cam", "cams", "hentai", "onlyfans"]),
        ("dating", &["dating", "tinder", "bumble", "hinge", "grindr", "match", "okcupid"]),
        ("employment", &["jobs", "careers", "career", "recruit", "recruiting", "resume", "hiring", "indeed", "glassdoor"]),
        ("legal", &["lawyer", "legal", "attorney", "court", "immigration", "visa", "asylum", "bail"]),
        ("religion", &["church", "mosque", "temple", "synagogue", "islam", "christian", "catholic", "jewish", "hindu", "buddhist"]),
        ("politics", &["party", "campaign", "vote", "voting", "election", "union", "activist", "protest"]),
    ];

    let label = host.split('.').next().unwrap_or(host);
    let tokens: Vec<&str> = host
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();

    for (cat, keywords) in GROUPS {
        for kw in *keywords {
            for t in &tokens {
                // Exact token, or a compound built around a distinctive stem:
                // `healthline` and `myclinic` count, `medium` and `investigate` do not.
                let matched = t == kw
                    || (kw.len() >= 5 && t.starts_with(kw))
                    || (kw.len() >= 6 && t.ends_with(kw));
                if matched {
                    return Some(cat);
                }
            }
            if label == *kw {
                return Some(cat);
            }
        }
    }

    // Government and education suffixes are a category of their own.
    if host.ends_with(".gov") || host.contains(".gov.") || host.ends_with(".mil") {
        return Some("government");
    }
    None
}

/// Score an extension by the reach its declared permissions give it.
pub fn extension_risk(e: &ExtensionRow) -> (i64, String) {
    let mut score = 0i64;
    let mut notes: Vec<String> = Vec::new();

    let broad_host = e.host_permissions.iter().any(|h| {
        h == "<all_urls>"
            || h.starts_with("*://*/")
            || h == "*://*/*"
            || h == "http://*/*"
            || h == "https://*/*"
    });
    if broad_host {
        score += 40;
        notes.push("can read and change data on every site you visit".into());
    } else if e.host_permissions.len() > 10 {
        score += 10;
        notes.push(format!("host access to {} site patterns", e.host_permissions.len()));
    }

    const SENSITIVE: &[(&str, i64, &str)] = &[
        ("webRequest", 15, "sees every network request"),
        ("webRequestBlocking", 10, "can block or rewrite requests"),
        ("cookies", 15, "can read and set cookies"),
        ("history", 20, "can read your browsing history"),
        ("browsingData", 10, "can clear browsing data"),
        ("tabs", 10, "can see the URL of every tab"),
        ("management", 10, "can manage other extensions"),
        ("debugger", 25, "can attach a debugger to pages"),
        ("proxy", 20, "can route your traffic through a proxy"),
        ("downloads", 5, "can read and start downloads"),
        ("clipboardRead", 15, "can read your clipboard"),
        ("nativeMessaging", 10, "can talk to a program on this machine"),
        ("privacy", 10, "can change privacy settings"),
        ("desktopCapture", 15, "can capture your screen"),
        ("geolocation", 10, "can read your location"),
        ("scripting", 10, "can inject scripts into pages"),
    ];

    for (perm, weight, note) in SENSITIVE {
        if e.permissions.iter().any(|p| p.split(' ').next() == Some(perm)) {
            score += weight;
            notes.push((*note).to_string());
        }
    }

    (score.min(100), notes.join("; "))
}

/// Work out `(host, classification, owner, sensitive_category)` for every domain
/// this run touched.
pub fn classify_all(
    store: &Store,
    run_id: i64,
) -> Result<Vec<(String, Option<String>, Option<String>, Option<String>)>> {
    let mut stmt = store.conn.prepare(
        "SELECT d.host, d.etld1,
                COALESCE((SELECT SUM(a.visit_count) FROM domain_activity a
                          WHERE a.run_id = ?1 AND a.domain_id = d.id), 0) AS visits
         FROM domains d
         WHERE EXISTS (SELECT 1 FROM domain_activity a WHERE a.run_id = ?1 AND a.domain_id = d.id)
            OR EXISTS (SELECT 1 FROM cookies c         WHERE c.run_id = ?1 AND c.domain_id = d.id)
            OR EXISTS (SELECT 1 FROM storage_origins s WHERE s.run_id = ?1 AND s.domain_id = d.id)",
    )?;

    let rows = stmt.query_map(params![run_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;

    let table = tracker_table();
    let mut out = Vec::new();
    for row in rows {
        let (host, etld1, visits) = row?;
        let key = etld1.clone().unwrap_or_else(|| host.clone());

        let hit = table.get(host.as_str()).or_else(|| table.get(key.as_str()));
        let (class, owner) = match hit {
            Some(t) => (t.category.to_string(), Some(t.owner.to_string())),
            None if visits > 0 => ("first_party".to_string(), None),
            None => ("unknown".to_string(), None),
        };

        out.push((
            host.clone(),
            Some(class),
            owner,
            sensitive_category(&host).map(|s| s.to_string()),
        ));
    }
    Ok(out)
}

const DAY_MS: i64 = 86_400_000;

/// The findings list, most serious first.
pub fn findings(store: &Store, run_id: i64, tagged: Option<(i64,i64)>) -> Result<Vec<Finding>> {
    let conn = &store.conn;
    let now: i64 = conn.query_row("SELECT started_at FROM scan_runs WHERE id=?1", [run_id], |r| r.get(0))?;
    let mut out: Vec<Finding> = Vec::new();

    // 1. Trackers holding persistent site storage. This is the headline finding:
    //    clearing cookies does not touch Local Storage, IndexedDB or workers.
    {
        let mut stmt = conn.prepare(
            "SELECT d.host, COALESCE(d.tracker_owner, ''), SUM(s.size_bytes), COUNT(*)
             FROM storage_origins s JOIN domains d ON d.id = s.domain_id
             WHERE s.run_id = ?1
               AND d.classification NOT IN ('first_party', 'unknown', 'cdn')
               AND s.kind IN ('local_storage', 'indexeddb', 'service_worker', 'cache_storage')
             GROUP BY d.host
             ORDER BY 3 DESC",
        )?;
        let rows: Vec<(String, String, i64, i64)> = stmt
            .query_map(params![run_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<i64>>(2)?.unwrap_or(0), r.get(3)?))
            })?
            .filter_map(|r| r.ok())
            .collect();

        if !rows.is_empty() {
            let owners: Vec<String> = {
                let mut v: Vec<String> = rows
                    .iter()
                    .map(|r| if r.1.is_empty() { r.0.clone() } else { r.1.clone() })
                    .collect();
                v.sort();
                v.dedup();
                v
            };
            out.push(Finding {
                severity: Severity::High,
                category: "Persistent tracking".into(),
                title: format!("{} tracker domains keep data in site storage", rows.len()),
                detail: format!(
                    "These are not cookies: Local Storage, IndexedDB and service workers survive \
                     the usual \"clear cookies\" and keep an identifier for you. Organisations \
                     involved: {}.",
                    truncate_list(&owners, 8)
                ),
                subject: None,
                fix: None,
                action: "Block third-party cookies (Chrome and Edge: Settings → Privacy and \
                         security; Firefox: Enhanced Tracking Protection → Strict), then clear \
                         site data rather than cookies alone — in Chrome, Delete browsing data \
                         → Advanced → “Cookies and other site data”. A content \
                         blocker such as uBlock Origin stops most of it coming back."
                    .into(),
                count: rows.len() as i64,
            });
            for (host, owner, size, kinds) in rows.iter().take(10) {
                out.push(Finding {
                    // A named operator is a known quantity: you can look up
                    // what Meta or Google does with it, and you probably use
                    // the site. An unaccountable host is the worse case, and
                    // gets its own finding below at the higher severity.
                    severity: Severity::Medium,
                    category: "Persistent tracking".into(),
                    title: format!("{host} holds site storage"),
                    detail: format!(
                        "{} across {} store(s){}. {}",
                        crate::util::fmt_bytes(*size as u64),
                        kinds,
                        if owner.is_empty() { String::new() } else { format!(", operated by {owner}") },
                        if owner.is_empty() {
                            "A known tracking host."
                        } else {
                            "Who holds this is known, and clearing it signs you out of that \
                             site — judge it against how much you want to be signed in."
                        }
                    ),
                    subject: Some(host.clone()),
                    fix: Some(
                        crate::fix::Fix::SiteData {
                            host: host.clone(),
                        }
                        .to_json(),
                    ),
                    action: format!(
                        "To remove only this one and leave every other site signed in: Chrome \
                         → Settings → Privacy and security → Third-party cookies \
                         → See all site data and permissions, search {host}, delete. In \
                         Firefox: Settings → Privacy & Security → Manage Data."
                    ),
                    count: *size,
                });
            }
        }
    }

    // 1b. The same storage, held by hosts nobody can account for: not in the
    //     tracker list, and with no history entry anywhere. With a known
    //     company you can at least read their policy and decide; here there is
    //     nothing to read and nothing to decide against.
    {
        let mut stmt = conn.prepare(
            "SELECT d.host, SUM(s.size_bytes), COUNT(*)
             FROM storage_origins s JOIN domains d ON d.id = s.domain_id
             WHERE s.run_id = ?1
               AND COALESCE(d.classification, 'unknown') = 'unknown'
               AND s.kind IN ('local_storage', 'indexeddb', 'service_worker', 'cache_storage')
             GROUP BY d.host
             ORDER BY 2 DESC",
        )?;
        let rows: Vec<(String, i64, i64)> = stmt
            .query_map(params![run_id], |r| {
                Ok((r.get(0)?, r.get::<_, Option<i64>>(1)?.unwrap_or(0), r.get(2)?))
            })?
            .filter_map(|r| r.ok())
            .collect();

        if !rows.is_empty() {
            let names: Vec<String> = rows.iter().map(|r| r.0.clone()).collect();
            let total: i64 = rows.iter().map(|r| r.1).sum();
            out.push(Finding {
                severity: Severity::High,
                category: "Unaccounted site storage".into(),
                title: format!(
                    "{} domains you cannot place are keeping data here",
                    rows.len()
                ),
                detail: format!(
                    "{} in all. None of these is in the tracker list, and none has a history \
                     entry, so nothing on this machine says who they are or why they are \
                     holding data. A site you use and recognise is a judgement you can make; \
                     this is not. Most of it: {}.",
                    crate::util::fmt_bytes(total.max(0) as u64),
                    truncate_list(&names, 10)
                ),
                subject: None,
                fix: None,
                action: "Go through them and clear the ones you do not recognise — each has a \
                         button here that clears that one host and leaves every other site \
                         signed in. They come back if the page that set them is loaded again, \
                         so blocking third-party cookies and running a content blocker is what \
                         keeps them away."
                    .into(),
                count: rows.len() as i64,
            });
            for (host, size, kinds) in rows.iter().take(10) {
                out.push(Finding {
                    severity: Severity::High,
                    category: "Unaccounted site storage".into(),
                    title: format!("{host} — not visited, not a known name"),
                    detail: format!(
                        "{} across {} store(s). It was left by something embedded in a page \
                         you did open. Clearing it costs you nothing you would notice, because \
                         you have no account here to be signed out of.",
                        crate::util::fmt_bytes(*size as u64),
                        kinds
                    ),
                    subject: Some(host.clone()),
                    fix: Some(crate::fix::Fix::SiteData { host: host.clone() }.to_json()),
                    action: format!(
                        "Clear {host} and nothing else. By hand: Chrome → Settings → Privacy \
                         and security → Third-party cookies → See all site data and \
                         permissions, search {host}, delete."
                    ),
                    count: *size,
                });
            }
        }
    }

    // 2. Domains with state but no visits: you never opened them, yet they hold
    //    cookies or storage on this machine.
    {
        let mut stmt = conn.prepare(
            "SELECT d.host, COUNT(*)
             FROM cookies c JOIN domains d ON d.id = c.domain_id
             WHERE c.run_id = ?1
               AND NOT EXISTS (SELECT 1 FROM domain_activity a
                               WHERE a.run_id = ?1 AND a.domain_id = d.id AND a.visit_count > 0)
             GROUP BY d.host
             ORDER BY 2 DESC",
        )?;
        let rows: Vec<(String, i64)> = stmt
            .query_map(params![run_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .filter_map(|r| r.ok())
            .collect();
        if !rows.is_empty() {
            let total: i64 = rows.iter().map(|r| r.1).sum();
            let names: Vec<String> = rows.iter().map(|r| r.0.clone()).collect();
            out.push(Finding {
                severity: Severity::Medium,
                category: "Third-party state".into(),
                title: format!("{} domains you never visited hold cookies here", rows.len()),
                detail: format!(
                    "{total} cookies belong to domains with no history entry, so they were set by \
                     content embedded in other pages. Most frequent: {}.",
                    truncate_list(&names, 10)
                ),
                subject: None,
                fix: Some(crate::fix::Fix::ThirdPartyCookies.to_json()),
                action: "These are set by embedded content, so blocking third-party cookies is what \
                         stops them: Chrome and Edge → Settings → Privacy and security \
                         → Third-party cookies → Block; Firefox → Enhanced Tracking \
                         Protection → Strict. Clear the existing ones afterwards."
                    .into(),
                count: rows.len() as i64,
            });
        }
    }

    // 3. Long-lived cookies.
    {
        let cutoff = now + 365 * DAY_MS;
        let (count, hosts): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COUNT(DISTINCT domain_id) FROM cookies
             WHERE run_id = ?1 AND expires_at IS NOT NULL AND expires_at > ?2",
            params![run_id, cutoff],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if count > 0 {
            out.push(Finding {
                severity: Severity::Medium,
                category: "Cookie lifetime".into(),
                title: format!("{count} cookies are set to last more than a year"),
                detail: format!(
                    "Spread across {hosts} domains. A long expiry is what makes a cookie useful \
                     for recognising you on later visits."
                ),
                subject: None,
                fix: None,
                action: "Have the browser clear cookies when it closes, and add exceptions for the \
                         few sites you want to stay signed in to: Chrome → Settings → \
                         Privacy and security → Third-party cookies → “Delete cookies \
                         when you close all windows”; Firefox → Privacy & Security → \
                         Cookies and Site Data → “Delete cookies and site data when Firefox \
                         is closed”."
                    .into(),
                count,
            });
        }
    }

    // 4. Cross-site capable cookies.
    {
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM cookies WHERE run_id = ?1 AND samesite = 'None'",
            params![run_id],
            |r| r.get(0),
        )?;
        if count > 0 {
            let partitioned: i64 = conn.query_row(
                "SELECT COUNT(*) FROM cookies
                 WHERE run_id = ?1 AND samesite = 'None' AND partition_key IS NOT NULL",
                params![run_id],
                |r| r.get(0),
            )?;
            out.push(Finding {
                severity: Severity::Medium,
                category: "Cross-site cookies".into(),
                title: format!("{count} cookies are usable across sites (SameSite=None)"),
                detail: format!(
                    "{partitioned} of them are partitioned, which limits them to one top-level \
                     site; the remaining {} can follow you between sites.",
                    count - partitioned
                ),
                subject: None,
                fix: None,
                action: "Blocking third-party cookies stops the unpartitioned ones being sent \
                         across sites; the partitioned (CHIPS) ones are already confined to the \
                         site you were on, and need nothing."
                    .into(),
                count,
            });
        }
    }

    // 5. Extensions with wide reach.
    {
        let mut stmt = conn.prepare(
            "SELECT e.name, e.ext_id, e.risk, e.risk_notes, p.browser, p.profile_key, e.enabled
             FROM extensions e JOIN profiles p ON p.id = e.profile_id
             WHERE e.run_id = ?1 AND e.risk >= 40
             ORDER BY e.risk DESC",
        )?;
        let rows: Vec<(String, String, i64, String, String, String, Option<i64>)> = stmt
            .query_map(params![run_id], |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    r.get(1)?,
                    r.get(2)?,
                    r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .filter_map(|r| r.ok())
            .collect();

        // The same extension is usually installed in several profiles; report it
        // once, and say where it is installed.
        let mut by_ext: HashMap<String, (String, i64, String, Vec<String>, bool)> = HashMap::new();
        for (name, ext_id, risk, notes, _browser, profile_key, enabled) in rows {
            let e = by_ext.entry(ext_id.clone()).or_insert((
                name.clone(),
                risk,
                notes.clone(),
                Vec::new(),
                false,
            ));
            e.3.push(profile_key.clone());
            if enabled.unwrap_or(1) != 0 {
                e.4 = true;
            }
        }

        let mut exts: Vec<_> = by_ext.into_iter().collect();
        exts.sort_by(|a, b| b.1 .1.cmp(&a.1 .1));
        for (ext_id, (name, risk, notes, profiles, any_enabled)) in exts.iter().take(15) {
            let state = if *any_enabled { "" } else { " (disabled everywhere)" };
            // The headline is the single widest power it holds; the rest of
            // the list belongs in the detail, or one extension fills the view.
            let headline = notes
                .split("; ")
                .next()
                .unwrap_or("holds sensitive permissions")
                .to_string();
            out.push(Finding {
                severity: if *risk >= 60 { Severity::High } else { Severity::Medium },
                category: "Extension reach".into(),
                title: format!("{name}{state}: {headline}"),
                detail: format!(
                    "Reach score {risk}/100. It {notes}. Installed in {} profile(s): {}. \
                     Extension id {ext_id}.",
                    profiles.len(),
                    truncate_list(profiles, 6)
                ),
                subject: Some(name.clone()),
                fix: None,
                action: "Narrow what it can reach, or remove it: Chrome and Edge → \
                         Extensions → Details → Site access → “On click” or a \
                         specific list of sites. An extension with access to every site can read \
                         and change any page you open, banking and webmail included, and it keeps \
                         that access through updates."
                    .into(),
                count: *risk,
            });
        }
    }

    // 6. Sensitive-category browsing, and whether trackers are present alongside it.
    {
        let mut stmt = conn.prepare(
            "SELECT d.sensitive_category, COUNT(DISTINCT d.id), SUM(a.visit_count)
             FROM domain_activity a JOIN domains d ON d.id = a.domain_id
             WHERE a.run_id = ?1 AND d.sensitive_category IS NOT NULL AND a.visit_count > 0
             GROUP BY d.sensitive_category
             ORDER BY 3 DESC",
        )?;
        let rows: Vec<(String, i64, i64)> = stmt
            .query_map(params![run_id], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<i64>>(2)?.unwrap_or(0))))?
            .filter_map(|r| r.ok())
            .collect();
        if !rows.is_empty() {
            let summary = rows
                .iter()
                .map(|(cat, n, v)| format!("{cat}: {n} sites, {v} visits"))
                .collect::<Vec<_>>()
                .join("; ");
            out.push(Finding {
                severity: Severity::Medium,
                category: "Sensitive browsing".into(),
                title: "History includes sites in sensitive categories".into(),
                detail: format!(
                    "{summary}. Category is guessed from the domain name, so check before acting \
                     on it. It matters because the same trackers are usually embedded on these \
                     pages too."
                ),
                subject: None,
                fix: None,
                action: "Read the list before acting — the category is a guess from the domain \
                         name. If these are visits you would rather not have tied to a profile of \
                         you, use a private window for them, and clear those sites’ data \
                         individually rather than everything."
                    .into(),
                count: rows.iter().map(|r| r.1).sum(),
            });
        }
    }

    // 7. Local stores holding sensitive data.
    {
        let mut stmt = conn.prepare(
            "SELECT p.profile_key, s.store, s.item_count, s.note
             FROM data_stores s JOIN profiles p ON p.id = s.profile_id
             WHERE s.run_id = ?1 AND s.item_count > 0
             ORDER BY s.item_count DESC",
        )?;
        let rows: Vec<(String, String, i64, String)> = stmt
            .query_map(params![run_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, Option<String>>(3)?.unwrap_or_default()))
            })?
            .filter_map(|r| r.ok())
            .collect();

        // One finding per kind of store, totalled across profiles, rather than
        // one per profile — otherwise a machine with many profiles drowns the list.
        let mut by_store: HashMap<String, (i64, String, Vec<String>)> = HashMap::new();
        for (profile_key, store_name, count, note) in rows {
            let e = by_store
                .entry(store_name)
                .or_insert((0, note, Vec::new()));
            e.0 += count;
            e.2.push(format!("{profile_key} ({count})"));
        }

        let mut stores: Vec<_> = by_store.into_iter().collect();
        stores.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
        for (store_name, (total, note, places)) in &stores {
            let severity = match store_name.as_str() {
                "saved_passwords" | "saved_cards" => Severity::High,
                "autofill_entries" | "saved_addresses" => Severity::Medium,
                _ => Severity::Info,
            };
            out.push(Finding {
                severity,
                category: "Sensitive local data".into(),
                title: store_label(store_name, *total),
                detail: format!("{note} Per profile: {}.", truncate_list(places, 8)),
                subject: Some(store_name.clone()),
                fix: match store_name.as_str() {
                    "autofill_entries" => Some(crate::fix::Fix::Autofill.to_json()),
                    "download_records" => Some(crate::fix::Fix::Downloads.to_json()),
                    // Passwords, cards and addresses are never deleted from
                    // here: a lost credential cannot be put back.
                    _ => None,
                },
                action: store_action(store_name).into(),
                count: *total,
            });
        }
    }

    // 8. Registry switches that leave collection on.
    {
        let mut stmt = conn.prepare(
            "SELECT area, value_name, value_data, meaning, key_path
             FROM registry_settings
             WHERE run_id = ?1 AND verdict = 'attention'
             ORDER BY area",
        )?;
        let rows: Vec<(String, String, String, String, String)> = stmt
            .query_map(params![run_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    r.get(4)?,
                ))
            })?
            .filter_map(|r| r.ok())
            .collect();

        let typed: Vec<&(String, String, String, String, String)> = rows
            .iter()
            .filter(|r| r.0 == "Browsing data in registry")
            .collect();
        if !typed.is_empty() {
            out.push(Finding {
                severity: Severity::Medium,
                category: "Browsing data outside the browser".into(),
                title: format!("{} typed URLs are stored in the registry", typed.len()),
                detail: "HKCU\\Software\\Microsoft\\Internet Explorer\\TypedURLs keeps addresses \
                         typed into the Windows shell. Clearing browser history leaves them in place."
                    .into(),
                subject: None,
                fix: Some(crate::fix::Fix::TypedUrls.to_json()),
                action: "Clear them from Internet Explorer’s own history (run inetcpl.cpl \
                         → Delete → History), or delete the values under \
                         HKCU\\Software\\Microsoft\\Internet Explorer\\TypedURLs with regedit. \
                         The button here does the same thing, and keeps a copy of what it \
                         removed."
                    .into(),
                count: typed.len() as i64,
            });
        }

        for (area, name, value, meaning, key_path) in rows.iter().filter(|r| r.0 != "Browsing data in registry") {
            out.push(Finding {
                severity: Severity::Low,
                category: format!("Settings: {area}"),
                title: format!("{name} = {value}"),
                detail: format!("{meaning}. Key: {key_path}."),
                subject: Some(name.clone()),
                fix: registry_fix(key_path, name, value),
                action: registry_action(key_path).into(),
                count: 1,
            });
        }
    }

    // 9. Tracking parameters carried in visited URLs.
    {
        let row = tagged.or_else(|| conn
            .query_row(
                "SELECT COUNT(*), COUNT(DISTINCT domain_id) FROM urls
                 WHERE run_id = ?1 AND tracking_params IS NOT NULL",
                params![run_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok());
        if let Some((count, domains)) = row {
            if count > 0 {
                out.push(Finding {
                    severity: Severity::Low,
                    category: "Link tagging".into(),
                    title: format!("{count} visited URLs carry tracking parameters"),
                    detail: format!(
                        "Across {domains} domains. Parameters such as gclid, fbclid and utm_* tie a \
                         click back to a campaign and, often, to a profile of you."
                    ),
                    subject: None,
                    fix: None,
                    action: "Firefox strips the common ones under Enhanced Tracking Protection \
                             → Strict; an extension such as ClearURLs does the same in \
                             Chrome. When you share a link, cut everything from the “?” \
                             onwards unless the page needs it."
                        .into(),
                    count,
                });
            }
        }
    }

    // 10. Scale of the picture, as context rather than a problem.
    {
        let (domains, visits): (i64, i64) = conn.query_row(
            "SELECT COUNT(DISTINCT domain_id), COALESCE(SUM(visit_count), 0)
             FROM domain_activity WHERE run_id = ?1",
            params![run_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let trackers: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT tracker_owner) FROM domains
             WHERE tracker_owner IS NOT NULL
               AND (EXISTS (SELECT 1 FROM cookies c WHERE c.run_id = ?1 AND c.domain_id = domains.id)
                 OR EXISTS (SELECT 1 FROM storage_origins s WHERE s.run_id = ?1 AND s.domain_id = domains.id)
                 OR EXISTS (SELECT 1 FROM domain_activity a WHERE a.run_id = ?1 AND a.domain_id = domains.id))",
            params![run_id],
            |r| r.get(0),
        )?;
        out.push(Finding {
            severity: Severity::Info,
            category: "Overview".into(),
            title: format!("{domains} domains, {visits} visits, {trackers} tracking organisations"),
            detail: "Counted across every browser profile found for this user.".into(),
            subject: None,
            fix: None,
            action: String::new(),
            count: domains,
        });
    }

    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.count.cmp(&a.count)));
    Ok(out)
}

/// What to do about a store that holds sensitive data.
///
/// Why a finding of this kind matters, in plain terms: what someone can
/// actually do with what was found, and what it costs you to clear it.
///
/// Keyed on the finding's category rather than stored with it, so an old scan
/// read back from the store gets today's wording.
pub fn risk_note(category: &str) -> &'static str {
    if category.starts_with("Settings:") {
        return "A switch left on here feeds the advertising and personalisation side of \
                Windows: an identifier apps can read, suggestions built from what you do, and \
                diagnostics tied back to your account. Turning it off costs you tailored \
                suggestions and nothing else, and it can be turned back on.";
    }
    match category {
        "Unaccounted site storage" => {
            "Something embedded in a page you opened left an identifier on this machine, and \
             nothing here says who it belongs to. That identifier is how the same party \
             recognises this browser on every other page it appears in, which is how a profile \
             of your browsing gets assembled across sites that have no relationship with each \
             other. Because you have no account with them, clearing it signs you out of \
             nothing."
        }
        "Persistent tracking" => {
            "Local Storage, IndexedDB and service workers are not cookies, and “clear cookies” \
             does not touch them — so an identifier put there outlives the clean-up most \
             people think they have done. For a company you recognise the trade is at least \
             legible: they hold a record of where you have been, and you get to stay signed \
             in. Clearing one site's storage signs you out of that site only."
        }
        "Third-party state" => {
            "You never opened these domains; embedded content on other pages set them. Each \
             cookie is a way of recognising this browser again on the next site that embeds \
             the same content, which is what joins your visits together into one profile. \
             Deleting them logs you out of nothing, because you were never logged in."
        }
        "Cookie lifetime" => {
            "A cookie that lasts years is what makes you the same person to a site months \
             later, long after you have forgotten the visit. Short-lived cookies still let you \
             shop and sign in; the long expiry is for the site's benefit, not yours."
        }
        "Cross-site cookies" => {
            "A SameSite=None cookie is sent even when the request comes from a different site, \
             which is the mechanism behind cross-site tracking and part of the exposure behind \
             request-forgery attacks. Partitioned ones are confined to the site you were on \
             and are fine; the rest can follow you."
        }
        "Extension reach" => {
            "An extension with access to every site can read and change every page you open, \
             including your mail, your bank and anything you type into a form. That is normal \
             for some tools and absurd for others; the question is whether this one needs it. \
             Ownership of a popular extension changes hands, and the new owner inherits that \
             access without asking you again."
        }
        "Sensitive browsing" => {
            "These are guesses from domain names, so check them before acting. What matters is \
             that health, finance and similar visits sit in the same history file as \
             everything else, readable by anything running as you, and are the entries most \
             worth not keeping."
        }
        "Sensitive local data" => {
            "Saved passwords and cards are encrypted with your Windows account, which means \
             any program running as you can read them without a prompt — that is the whole \
             exposure. Form entries and the download list are plain history of what you typed \
             and fetched, kept indefinitely and pruned by nothing."
        }
        "Browsing data outside the browser" => {
            "Addresses typed into the Windows shell are kept in the registry, not in the \
             browser, so clearing browser history leaves them untouched and they are easy to \
             overlook entirely."
        }
        "Link tagging" => {
            "Parameters such as gclid and fbclid identify the click, not the page, so they tie \
             this visit back to an ad, a campaign and often to you by name. They are also \
             carried along when you paste a link to someone else."
        }
        _ => {
            "Context rather than a problem: it says how much is here, which is the thing worth \
             comparing between scans."
        }
    }
}

/// Where to go and what it means. Nothing here is decrypted or read: these are
/// counts. Two of these stores — remembered form entries and the download
/// list — also have a button that clears them; passwords, cards and addresses
/// never do.
fn store_action(store: &str) -> &'static str {
    match store {
        "saved_passwords" => {
            "They are encrypted with your Windows account, which means any program running as you \
             can read them without asking. Keep them in a password manager instead, turn off \
             “Offer to save passwords”, and require Windows Hello before autofill: Chrome \
             → Settings → Autofill and passwords → Google Password Manager → Settings."
        }
        "saved_cards" => {
            "Remove the cards you do not use, and keep the device re-authentication prompt on: \
             Chrome → Settings → Autofill and passwords → Payment methods. A card held \
             in your Google account rather than on this device is not stored here."
        }
        "saved_addresses" => {
            "Remove the entries you do not need at Chrome → Settings → Autofill and \
             passwords → Addresses and more. These fill in silently on checkout pages."
        }
        "autofill_entries" => {
            "These accumulate from every form you type into and are never pruned. Clear them with \
             Delete browsing data → Advanced → “Autofill form data”, and turn off \
             “Save and fill addresses” if you would rather they were not kept."
        }
        "download_records" => {
            "This is the list of what you downloaded and where each file was saved, not the files \
             themselves. Clear it from the browser’s Downloads page, or with Delete browsing \
             data → “Download history”. The files stay where they are."
        }
        "sync_enabled" => {
            "Check what leaves this machine at Chrome → Settings → You and Google → Sync \
             and Google services → Manage what you sync, and set a sync passphrase so the \
             provider cannot read it. Firefox: Settings → Sync."
        }
        _ => {
            "Review what is kept here and clear what you do not need, from the browser’s own \
             settings."
        }
    }
}

/// The fix for a Windows setting, when it is one the tool can set itself.
///
/// Only per-user values: the telemetry policies live under HKLM and belong to
/// whoever administers the machine. The value to write comes from the same
/// table the scanner judges against, so advice and action cannot drift apart.
fn registry_fix(key_path: &str, name: &str, current: &str) -> Option<String> {
    let (path, want) = crate::scan::registry::user_fix(key_path, name)?;
    // Nothing to do if it already says what we would write.
    if current.trim() == want.to_string() {
        return None;
    }
    Some(
        crate::fix::Fix::Registry {
            path,
            name: name.to_string(),
            want,
        }
        .to_json(),
    )
}

/// What to do about a Windows setting that leaves collection on. Matched on
/// the registry path, because several of the checks share a value name.
fn registry_action(key_path: &str) -> &'static str {
    let k = key_path.to_ascii_lowercase();
    if k.contains("advertisinginfo") {
        "Settings → Privacy & security → General: turn off “Let apps show me \
         personalised ads using my advertising ID”. It resets the ID as well."
    } else if k.contains("inputpersonalization") || k.contains(r"input\tipc") {
        "Settings → Privacy & security → Inking & typing personalisation: turn it off. \
         That stops typing and inking samples being collected for the custom dictionary."
    } else if k.contains(r"personalization\settings") {
        "Settings → Privacy & security → Speech: turn off online speech recognition if \
         you do not use voice typing."
    } else if k.contains("contentdeliverymanager") {
        "Settings → Privacy & security → General: turn off suggested content, and \
         Settings → Personalisation → Start: turn off app suggestions."
    } else if k.contains("siuf") {
        "Settings → Privacy & security → Diagnostics & feedback → Feedback \
         frequency: Never."
    } else if k.contains(r"currentversion\search") {
        "Settings → Privacy & security → Search permissions: turn off cloud content \
         search, so Start-menu searches stay on this machine."
    } else if k.contains("datacollection") {
        "Settings → Privacy & security → Diagnostics & feedback: choose “Required \
         diagnostic data” and turn off tailored experiences. On a managed machine this value \
         is set by policy and your administrator owns it."
    } else if k.contains(r"currentversion\privacy") {
        "Settings → Privacy & security → Diagnostics & feedback: turn off “Tailored \
         experiences”."
    } else if k.contains("urlassociations") {
        "Nothing to do — this is which browser opens your links, listed so the rest of the \
         report can be read in context."
    } else {
        "Change it from the matching page in Windows Settings. Where this one is a per-user \
         value the tool can set, the finding has a button that writes it and records the old \
         value so it can be put back."
    }
}

/// Readable heading for a data store and its item count.
fn store_label(store: &str, count: i64) -> String {
    let s = if count == 1 { "" } else { "s" };
    match store {
        "saved_passwords" => format!("{count} saved password{s} on this machine"),
        "saved_cards" => format!("{count} saved payment card{s} on this machine"),
        "saved_addresses" => format!(
            "{count} saved address{} on this machine",
            if count == 1 { "" } else { "es" }
        ),
        "autofill_entries" => format!(
            "{count} remembered form entr{} on this machine",
            if count == 1 { "y" } else { "ies" }
        ),
        "download_records" => format!("{count} download record{s} on this machine"),
        "sync_enabled" => format!("Browser sync is on in {count} profile{s}"),
        other => format!("{count} {}", other.replace('_', " ")),
    }
}

fn truncate_list(items: &[String], max: usize) -> String {
    if items.len() <= max {
        items.join(", ")
    } else {
        format!("{}, and {} more", items[..max].join(", "), items.len() - max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain() {
        assert_eq!(etld1("www.bbc.co.uk").as_deref(), Some("bbc.co.uk"));
        assert_eq!(etld1("a.b.example.com").as_deref(), Some("example.com"));
    }

    #[test]
    fn tracking_parameters_are_recognised() {
        let found = tracking_params_in("https://shop.example/p?gclid=abc&utm_source=mail&q=shoes");
        assert_eq!(found, vec!["gclid".to_string(), "utm_source".to_string()]);
        assert!(tracking_params_in("https://example.com/page?q=1").is_empty());
    }

    #[test]
    fn sensitive_categories_need_whole_words() {
        assert_eq!(sensitive_category("myclinic.example"), Some("health"));
        assert_eq!(sensitive_category("healthline.com"), Some("health"));
        assert_eq!(sensitive_category("irs.gov"), Some("government"));
        // "med" must not make medium.com medical, and ordinary words stay unlabelled.
        assert_eq!(sensitive_category("medium.com"), None);
        assert_eq!(sensitive_category("news.example"), None);
    }

    #[test]
    fn tracker_list_parses_and_resolves() {
        let table = tracker_table();
        assert!(table.contains_key("doubleclick.net"));
        assert_eq!(table.get("doubleclick.net").unwrap().owner, "Google");
    }

    #[test]
    fn extension_reach_scores_broad_host_access() {
        let wide = ExtensionRow {
            ext_id: "a".into(),
            name: "Wide".into(),
            version: "1".into(),
            enabled: Some(true),
            permissions: vec!["history".into(), "cookies".into()],
            host_permissions: vec!["<all_urls>".into()],
        };
        let narrow = ExtensionRow {
            ext_id: "b".into(),
            name: "Narrow".into(),
            version: "1".into(),
            enabled: Some(true),
            permissions: vec!["storage".into()],
            host_permissions: vec!["https://one.example/*".into()],
        };
        let (wide_score, notes) = extension_risk(&wide);
        let (narrow_score, _) = extension_risk(&narrow);
        assert!(wide_score >= 60, "wide reach should score high, got {wide_score}");
        assert!(narrow_score < 40, "narrow reach should score low, got {narrow_score}");
        assert!(notes.contains("every site"));
    }

    #[test]
    fn truncating_a_list_reports_the_remainder() {
        let items: Vec<String> = (1..=5).map(|i| format!("i{i}")).collect();
        assert_eq!(truncate_list(&items, 5), "i1, i2, i3, i4, i5");
        assert_eq!(truncate_list(&items, 2), "i1, i2, and 3 more");
    }

    /// Every kind of finding that asks something of the reader explains why.
    /// The one that is only context keeps the general wording.
    #[test]
    fn each_kind_of_finding_says_what_the_risk_is() {
        let general = risk_note("a category nobody has written about");
        for category in [
            "Unaccounted site storage",
            "Persistent tracking",
            "Third-party state",
            "Cookie lifetime",
            "Cross-site cookies",
            "Extension reach",
            "Sensitive browsing",
            "Sensitive local data",
            "Browsing data outside the browser",
            "Link tagging",
            "Settings: Privacy",
            "Settings: Telemetry",
        ] {
            let note = risk_note(category);
            assert_ne!(note, general, "{category} has nothing of its own to say");
            assert!(note.len() > 80, "{category} says too little");
        }
        assert_eq!(risk_note("Overview"), general);
    }
}
