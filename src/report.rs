//! Standalone HTML report. No external fonts, scripts or images, so it can be
//! read offline and archived as a single file.

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::fmt::Write as _;
use std::path::Path;

use crate::util::{fmt_bytes, fmt_ts};
use crate::views;

pub fn write_html(conn: &Connection, run_id: i64, out: &Path) -> Result<()> {
    let html = render(conn, run_id)?;
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    std::fs::write(out, html).with_context(|| format!("writing {}", out.display()))?;
    Ok(())
}

pub fn render(conn: &Connection, run_id: i64) -> Result<String> {
    let info = views::run_info(conn, run_id)?;
    let findings = views::findings(conn, run_id)?;
    let domains = views::domains(conn, run_id)?;
    let cookies = views::cookies(conn, run_id)?;
    let storage = views::storage(conn, run_id)?;
    let extensions = views::extensions(conn, run_id)?;
    let registry = views::registry(conn, run_id)?;
    let data_stores = views::data_stores(conn, run_id)?;
    let profiles = views::profiles(conn, run_id)?;
    let warnings = views::warnings(conn, run_id)?;

    let trackers: Vec<_> = domains.iter().filter(|d| d.is_tracker()).collect();
    let third_party_only: Vec<_> = domains.iter().filter(|d| d.is_third_party_only()).collect();
    let total_storage: i64 = storage.iter().map(|s| s.size_bytes).sum();
    let visits: i64 = domains.iter().map(|d| d.visits).sum();
    let samesite_none = cookies.iter().filter(|c| c.samesite == "None").count();

    let mut h = String::with_capacity(256 * 1024);

    h.push_str(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Looking Glass report</title>
<style>
:root {
  --bg: #ffffff; --fg: #17191c; --muted: #5c6570; --line: #e3e6ea; --card: #f7f8fa;
  --high: #b3261e; --medium: #9a5b00; --low: #3b5bdb; --info: #5c6570; --ok: #1f7a3d;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #15171a; --fg: #e8eaed; --muted: #9aa3ad; --line: #2a2e34; --card: #1c1f23;
    --high: #f2817a; --medium: #e0a458; --low: #8fa6f5; --info: #9aa3ad; --ok: #6ec58a;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg);
  font: 15px/1.55 "Segoe UI", system-ui, sans-serif; }
.wrap { max-width: 1120px; margin: 0 auto; padding: 32px 24px 72px; }
h1 { font-size: 26px; margin: 0 0 4px; letter-spacing: -0.01em; }
h2 { font-size: 19px; margin: 40px 0 8px; letter-spacing: -0.01em; }
p.sub { color: var(--muted); margin: 0 0 24px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 24px 0; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; }
.card .n { font-size: 24px; font-weight: 650; letter-spacing: -0.02em; }
.card .l { color: var(--muted); font-size: 13px; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 4px; font-size: 14px; }
th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-weight: 600; color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
tr:hover td { background: var(--card); }
code { font: 12.5px/1.4 "Cascadia Mono", Consolas, monospace; color: var(--muted); word-break: break-all; }
.badge { display: inline-block; font-size: 11px; font-weight: 650; text-transform: uppercase;
  letter-spacing: 0.04em; padding: 2px 7px; border-radius: 999px; border: 1px solid currentColor; }
.high { color: var(--high); } .medium { color: var(--medium); }
.low { color: var(--low); } .info { color: var(--info); } .ok { color: var(--ok); }
.finding { border: 1px solid var(--line); border-left: 3px solid currentColor; border-radius: 8px;
  padding: 12px 14px; margin: 8px 0; background: var(--card); }
.finding .t { font-weight: 620; color: var(--fg); margin: 6px 0 2px; }
.finding .d { color: var(--muted); font-size: 14px; }
.finding .a { margin-top: 8px; font-size: 13.5px; color: var(--fg); border-top: 1px dashed var(--line);
  padding-top: 8px; }
.finding .a b { color: currentColor; font-weight: 650; }
.finding .w { margin-top: 8px; font-size: 13.5px; color: var(--muted); }
.finding .w b { color: var(--fg); font-weight: 650; }
.todo { counter-reset: step; }
.todo li { margin: 10px 0; }
.todo li b { display: block; color: var(--fg); }
.note { border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; color: var(--muted);
  font-size: 13.5px; background: var(--card); }
footer { margin-top: 48px; color: var(--muted); font-size: 13px; border-top: 1px solid var(--line); padding-top: 16px; }
</style></head><body><div class="wrap">
"#,
    );

    let _ = write!(
        h,
        "<h1>Looking Glass report</h1>\n<p class=\"sub\">Scan {} on {} &middot; {} &middot; \
         {} profile(s) &middot; {} source(s) unreadable &middot; tool {}</p>\n",
        info.id,
        esc(&info.machine),
        esc(&fmt_ts(info.started_at.or(info.finished_at))),
        info.profiles_scanned,
        info.warnings,
        esc(&info.tool_version)
    );

    let _ = write!(
        h,
        r#"<div class="cards">
<div class="card"><div class="n">{}</div><div class="l">domains seen</div></div>
<div class="card"><div class="n">{}</div><div class="l">tracker domains</div></div>
<div class="card"><div class="n">{}</div><div class="l">domains you never visited</div></div>
<div class="card"><div class="n">{}</div><div class="l">cookies</div></div>
<div class="card"><div class="n">{}</div><div class="l">cross-site cookies</div></div>
<div class="card"><div class="n">{}</div><div class="l">site storage</div></div>
<div class="card"><div class="n">{}</div><div class="l">page visits</div></div>
<div class="card"><div class="n">{}</div><div class="l">extensions</div></div>
</div>"#,
        domains.len(),
        trackers.len(),
        third_party_only.len(),
        cookies.len(),
        samesite_none,
        fmt_bytes(total_storage.max(0) as u64),
        visits,
        extensions.len()
    );

    // ---- what to do: the distinct advice behind the findings that matter,
    // each step said once, in the order the findings are ranked.
    {
        let steps = views::top_actions(&findings, 6);
        if !steps.is_empty() {
            h.push_str("<h2>What to do</h2>\n");
            h.push_str(
                "<p class=\"sub\">Steps to take, worst first. Where this tool can carry one \
                 out itself there is a button for it in the app and a \
                 <code>lookingglass fix</code> on the command line, and it keeps a copy of \
                 whatever it removes.</p>\n<ol class=\"todo\">\n",
            );
            for f in steps {
                let _ = write!(h, "<li><b>{}</b>{}</li>\n", esc(&f.title), esc(&f.action));
            }
            h.push_str("</ol>\n");
        }
    }

    // ---- findings
    h.push_str("<h2>Findings</h2>\n");
    if findings.is_empty() {
        h.push_str("<p class=\"note\">No findings recorded for this scan.</p>\n");
    }
    for f in &findings {
        let class = match f.severity.as_str() {
            "high" => "high",
            "medium" => "medium",
            "low" => "low",
            _ => "info",
        };
        let why = format!(
            "<div class=\"w\"><b>Why it matters:</b> {}</div>",
            esc(crate::analysis::risk_note(&f.category))
        );
        let action = if f.action.is_empty() {
            String::new()
        } else if f.handled {
            format!(
                "<div class=\"a\"><b>Done:</b> this tool carried this one out after the scan, \
                 so the next scan will not report it. It was: {}</div>",
                esc(&f.action)
            )
        } else {
            format!(
                "<div class=\"a\"><b>What to do:</b> {}</div>",
                esc(&f.action)
            )
        };
        let _ = write!(
            h,
            "<div class=\"finding {class}\"><span class=\"badge\">{}</span> \
             <span class=\"l\">{}</span><div class=\"t\">{}</div><div class=\"d\">{}</div>\
             {why}{}</div>\n",
            esc(&f.severity),
            esc(&f.category),
            esc(&f.title),
            esc(&f.detail),
            action
        );
    }

    // ---- sensitive local data
    if !data_stores.is_empty() {
        h.push_str("<h2>Sensitive data stored locally</h2>\n");
        h.push_str("<p class=\"note\">Counts only. This tool reads no passwords, card numbers or \
                    form values, and decrypts nothing.</p>\n");
        h.push_str("<table><tr><th>Profile</th><th>Store</th><th class=\"num\">Items</th><th>What it means</th></tr>\n");
        for d in &data_stores {
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"d\">{}</td></tr>\n",
                esc(&d.profile),
                esc(&d.store.replace('_', " ")),
                d.item_count,
                esc(&d.note)
            );
        }
        h.push_str("</table>\n");
    }

    // ---- third-party state
    if !third_party_only.is_empty() {
        h.push_str("<h2>Domains holding data you never visited</h2>\n");
        h.push_str("<table><tr><th>Domain</th><th>Operator</th><th>Kind</th>\
                    <th class=\"num\">Cookies</th><th class=\"num\">Storage</th></tr>\n");
        for d in third_party_only.iter().take(100) {
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>\n",
                esc(&d.host),
                esc(&d.owner),
                esc(&pretty_class(&d.classification)),
                d.cookies,
                fmt_bytes(d.storage_bytes.max(0) as u64)
            );
        }
        h.push_str("</table>\n");
    }

    // ---- storage
    if !storage.is_empty() {
        h.push_str("<h2>Site storage that survives clearing cookies</h2>\n");
        h.push_str("<table><tr><th>Origin</th><th>Kind</th><th>Operator</th>\
                    <th class=\"num\">Size</th><th>Profile</th></tr>\n");
        for s in storage.iter().take(150) {
            let _ = write!(
                h,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td>{}</td></tr>\n",
                esc(&s.origin),
                esc(&pretty_kind(&s.kind)),
                esc(&s.owner),
                if s.size_bytes > 0 { fmt_bytes(s.size_bytes as u64) } else { "—".into() },
                esc(&s.profile)
            );
        }
        h.push_str("</table>\n");
    }

    // ---- top domains
    h.push_str("<h2>Most visited domains</h2>\n");
    h.push_str("<table><tr><th>Domain</th><th>Type</th><th>Operator</th><th>Category guess</th>\
                <th class=\"num\">Visits</th><th class=\"num\">Cookies</th><th>Last visit</th></tr>\n");
    for d in domains.iter().filter(|d| d.visits > 0).take(150) {
        let _ = write!(
            h,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td>\
             <td class=\"num\">{}</td><td>{}</td></tr>\n",
            esc(&d.host),
            esc(&pretty_class(&d.classification)),
            esc(&d.owner),
            esc(&d.sensitive),
            d.visits,
            d.cookies,
            esc(&fmt_ts(d.last_visit))
        );
    }
    h.push_str("</table>\n");

    // ---- cookies, grouped so the table stays readable
    if !cookies.is_empty() {
        let mut by_host: std::collections::HashMap<&str, (i64, i64, i64, String)> =
            std::collections::HashMap::new();
        for c in &cookies {
            let e = by_host
                .entry(c.host.as_str())
                .or_insert((0, 0, 0, c.owner.clone()));
            e.0 += 1;
            if c.samesite == "None" {
                e.1 += 1;
            }
            if c.persistent {
                e.2 += 1;
            }
        }
        let mut rows: Vec<_> = by_host.into_iter().collect();
        rows.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));

        h.push_str("<h2>Cookies by domain</h2>\n");
        h.push_str("<p class=\"note\">Names and flags only — no cookie values were read.</p>\n");
        h.push_str("<table><tr><th>Domain</th><th>Operator</th><th class=\"num\">Cookies</th>\
                    <th class=\"num\">Cross-site</th><th class=\"num\">Persistent</th></tr>\n");
        for (host, (total, none, persistent, owner)) in rows.iter().take(150) {
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>\n",
                esc(host),
                esc(owner),
                total,
                none,
                persistent
            );
        }
        h.push_str("</table>\n");
    }

    // ---- extensions
    if !extensions.is_empty() {
        h.push_str("<h2>Extensions</h2>\n");
        h.push_str("<table><tr><th>Name</th><th>Profile</th><th class=\"num\">Reach</th>\
                    <th>Why</th><th>Host access</th></tr>\n");
        for e in &extensions {
            let state = match e.enabled {
                Some(false) => " (disabled)",
                _ => "",
            };
            let _ = write!(
                h,
                "<tr><td>{}{}<br><code>{}</code></td><td>{}</td><td class=\"num\">{}</td>\
                 <td class=\"d\">{}</td><td><code>{}</code></td></tr>\n",
                esc(&e.name),
                state,
                esc(&e.ext_id),
                esc(&e.profile),
                e.risk,
                esc(&e.notes),
                esc(&truncate(&e.host_permissions, 160))
            );
        }
        h.push_str("</table>\n");
    }

    // ---- registry
    if !registry.is_empty() {
        h.push_str("<h2>Registry settings</h2>\n");
        h.push_str("<table><tr><th>Verdict</th><th>Setting</th><th>Value</th><th>Meaning</th><th>Key</th></tr>\n");
        for r in &registry {
            let class = match r.verdict.as_str() {
                "attention" => "medium",
                "ok" => "ok",
                _ => "info",
            };
            let _ = write!(
                h,
                "<tr><td><span class=\"badge {class}\">{}</span></td><td>{}</td><td>{}</td>\
                 <td class=\"d\">{}</td><td><code>{}</code></td></tr>\n",
                esc(&r.verdict),
                esc(&r.value_name),
                esc(&truncate(&r.value_data, 80)),
                esc(&r.meaning),
                esc(&r.key_path)
            );
        }
        h.push_str("</table>\n");
    }

    // ---- profiles and warnings
    h.push_str("<h2>Profiles read</h2>\n<table><tr><th>Profile</th><th>Name</th>\
                <th class=\"num\">Visits</th><th class=\"num\">Cookies</th><th>Path</th></tr>\n");
    for p in &profiles {
        let _ = write!(
            h,
            "<tr><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td><code>{}</code></td></tr>\n",
            esc(&p.key),
            esc(&p.display_name),
            p.visits,
            p.cookies,
            esc(&p.path)
        );
    }
    h.push_str("</table>\n");

    if !warnings.is_empty() {
        h.push_str("<h2>What could not be read</h2>\n<table><tr><th>Profile</th><th>Source</th><th>Reason</th></tr>\n");
        for w in &warnings {
            let _ = write!(
                h,
                "<tr><td>{}</td><td>{}</td><td class=\"d\">{}</td></tr>\n",
                esc(&w.profile),
                esc(&w.source),
                esc(&w.message)
            );
        }
        h.push_str("</table>\n");
    }

    h.push_str(
        "<footer>This scan only read: no browser profile, cookie, password store or registry key was \
         modified, and nothing left this machine. Cookie and credential <em>values</em> were never \
         read. Run <code>lookingglass purge-urls</code> to drop the stored full URLs and keep only \
         domain-level aggregates.</footer>\n</div></body></html>",
    );

    Ok(h)
}

fn pretty_class(c: &str) -> String {
    match c {
        "first_party" => "visited site",
        "adtech_exchange" => "ad exchange",
        "tag_manager" => "tag manager / consent",
        "session_replay" => "session recording",
        "fingerprinting" => "identity resolution",
        "" => "-",
        other => other,
    }
    .to_string()
}

fn pretty_kind(k: &str) -> String {
    k.replace('_', " ")
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let kept: String = s.chars().take(max).collect();
    format!("{kept}…")
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}
