//! Looking Glass — a local audit of what your browsers keep about you, and a
//! way to act on it.
//!
//! It reads browser profiles and a handful of registry values, stores what it
//! finds in its own SQLite database, and reports. Nothing is ever sent
//! anywhere. Scanning and reporting only read; the only code that writes is in
//! `fix`, it runs one named change at a time, says what it will do first, and
//! keeps a copy of whatever it removes.

// Hide the console window when the GUI starts from Explorer, but keep it for
// command-line use.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod analysis;
mod db;
mod finding_card;
mod fix;
mod gui;
mod launch;
mod guide;
mod model;
mod profiles;
mod report;
mod scan;
mod util;
mod views;
mod window_state;

use anyhow::{bail, Context, Result};
use std::path::PathBuf;

const HELP: &str = r#"Looking Glass — local browser privacy audit

USAGE
    lookingglass                      Open the desktop app
    lookingglass scan [options]       Scan now, write the database, print a summary
    lookingglass report [options]     Write an HTML report from the last scan
    lookingglass profiles             List the browser profiles that would be read
    lookingglass search <words>       Search page titles and URLs from the last scan
    lookingglass purge-urls [opts]    Delete the full-URL detail table, keep aggregates
    lookingglass fixes                List the fixes the last scan makes available
    lookingglass fix <n> [--yes]      Show what fix <n> would change, then do it
    lookingglass applied              List the changes this tool has made
    lookingglass undo <id>            Put back what change <id> took away
    lookingglass scans                List every scan kept in the database
    lookingglass delete-scan <n>      Throw away scan <n> (or `old`: keep the newest)
    lookingglass where                Print the database path

OPTIONS
    --db <path>     Database to use (default: %LOCALAPPDATA%\LookingGlass\audit.db)
    --run <id>      Which scan to report on (default: the most recent)
    --html <path>   Write a standalone HTML report here
    --open          Open the HTML report when it is written
    --limit <n>     How many search results to print (default 40)
    --no-urls       Do not keep full URLs; store domain-level aggregates only
    --no-registry   Skip registry values
    --no-storage    Skip the site-storage inventory
    --quiet         Only print the summary line
    --yes           Do not ask before making a change

Scanning and reporting only read. A change happens only through `fix`, or the
button beside a finding in the app, and each one says what it will do first.
Whatever a fix removes is copied into the backups folder beside the database,
so `undo` can put it back. Saved passwords, cards and addresses are never
deleted, and extensions are never removed: Chromium signs its own settings.
A browser's files are only written while that browser is closed.
"#;

struct Args {
    command: String,
    db: PathBuf,
    /// Anything on the line that is not an option: the words to search for.
    words: Vec<String>,
    run: Option<i64>,
    limit: usize,
    html: Option<PathBuf>,
    open: bool,
    no_urls: bool,
    no_registry: bool,
    no_storage: bool,
    quiet: bool,
    yes: bool,
}

fn parse_args() -> Result<Args> {
    let mut raw: Vec<String> = std::env::args().skip(1).collect();
    let command = match raw.first() {
        Some(c) if !c.starts_with('-') => raw.remove(0),
        Some(c) if c == "-h" || c == "--help" => "help".to_string(),
        Some(_) => "gui".to_string(),
        None => "gui".to_string(),
    };

    let mut args = Args {
        command,
        db: db::default_db_path(),
        words: Vec::new(),
        run: None,
        limit: 40,
        html: None,
        open: false,
        no_urls: false,
        no_registry: false,
        no_storage: false,
        quiet: false,
        yes: false,
    };

    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "--db" => {
                i += 1;
                let Some(v) = raw.get(i) else { bail!("--db needs a path") };
                args.db = PathBuf::from(v);
            }
            "--run" => {
                i += 1;
                let Some(v) = raw.get(i) else { bail!("--run needs a scan id") };
                args.run = Some(v.parse()?);
            }
            "--html" => {
                i += 1;
                let Some(v) = raw.get(i) else { bail!("--html needs a path") };
                args.html = Some(PathBuf::from(v));
            }
            "--open" => args.open = true,
            "--no-urls" => args.no_urls = true,
            "--no-registry" => args.no_registry = true,
            "--no-storage" => args.no_storage = true,
            "--limit" => {
                i += 1;
                let Some(v) = raw.get(i) else { bail!("--limit needs a number") };
                args.limit = v.parse()?;
            }
            "--quiet" => args.quiet = true,
            "--yes" | "-y" => args.yes = true,
            "-h" | "--help" => args.command = "help".into(),
            other if other.starts_with('-') => bail!("unknown option {other}"),
            other => args.words.push(other.to_string()),
        }
        i += 1;
    }

    Ok(args)
}

/// The release build is a windowed binary so the GUI starts without a console.
/// For command-line use, reattach to the console that launched us so `println!`
/// lands where the user can see it.
#[cfg(windows)]
fn attach_parent_console() {
    unsafe extern "system" {
        fn AttachConsole(process_id: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() -> Result<()> {
    let args = parse_args()?;

    #[cfg(windows)]
    if args.command != "gui" {
        attach_parent_console();
    }

    // Only touch the old location when the default store is the one in use.
    if args.db == db::default_db_path() {
        if let Some((from, to)) = db::migrate_legacy_store() {
            if args.command != "gui" && !args.quiet {
                println!(
                    "Moved the store from {} to {}, keeping earlier scans.",
                    from.display(),
                    to.display()
                );
            }
        }
    }

    match args.command.as_str() {
        "gui" => gui::run(args.db),
        "help" => {
            println!("{HELP}");
            Ok(())
        }
        "where" => {
            println!("{}", args.db.display());
            Ok(())
        }
        "profiles" => {
            let found = profiles::discover();
            if found.is_empty() {
                println!("No browser profiles found for this user.");
            }
            for p in &found {
                println!(
                    "{:<24} {:<10} {}",
                    p.key,
                    p.family.as_str(),
                    p.path.display()
                );
            }
            Ok(())
        }
        "scan" => cmd_scan(&args),
        "report" => cmd_report(&args),
        "search" => cmd_search(&args),
        "fixes" => cmd_fixes(&args),
        "fix" => cmd_fix(&args),
        "applied" => cmd_applied(&args),
        "undo" => cmd_undo(&args),
        "scans" => cmd_scans(&args),
        "delete-scan" => cmd_delete_scan(&args),
        "purge-urls" => {
            let mut store = db::Store::open(&args.db)?;
            let n = store.purge_urls(args.run)?;
            println!("Deleted {n} URL rows. Domain-level aggregates and findings are untouched.");
            Ok(())
        }
        other => {
            eprintln!("Unknown command {other}\n\n{HELP}");
            std::process::exit(2);
        }
    }
}

fn cmd_scan(args: &Args) -> Result<()> {
    let mut store = db::Store::open(&args.db)?;
    let opts = scan::ScanOptions {
        keep_urls: !args.no_urls,
        include_registry: !args.no_registry,
        include_storage: !args.no_storage,
        ..Default::default()
    };

    let quiet = args.quiet;
    let progress = move |msg: String| {
        if !quiet {
            println!("  {msg}");
        }
    };

    let summary = scan::run(&mut store, &opts, &progress)?;

    println!(
        "Scan {} complete: {} profiles, {} history rows, {} cookies, {} storage origins, \
         {} extensions, {} registry values, {} findings, {} warnings, {} ms",
        summary.run_id,
        summary.profiles,
        summary.history_rows,
        summary.cookie_rows,
        summary.storage_rows,
        summary.extension_rows,
        summary.registry_rows,
        summary.findings,
        summary.warnings,
        summary.elapsed_ms
    );
    println!("Database: {}", args.db.display());

    if !args.quiet {
        print_actions(&store.conn, summary.run_id);
    }

    if let Some(html) = &args.html {
        report::write_html(&store.conn, summary.run_id, html)?;
        println!("Report: {}", html.display());
        if args.open {
            open_path(html);
        }
    }

    Ok(())
}

/// The distinct advice behind the findings that matter, each step once.
/// Printed after a scan so the command line answers "so what do I do?" too.
fn print_actions(conn: &rusqlite::Connection, run_id: i64) {
    let Ok(findings) = views::findings(conn, run_id) else {
        return;
    };
    let steps = views::top_actions(&findings, 6);
    if steps.is_empty() {
        return;
    }
    println!("\nWhat to do (nothing here was changed for you):");
    for (i, f) in steps.iter().enumerate() {
        println!("  {}. {}", i + 1, f.title);
        for line in wrap(&f.action, 86) {
            println!("     {line}");
        }
    }
}

/// Fold a paragraph to a width, so the advice stays readable in a console.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            out.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        out.push(line);
    }
    out
}

/// The scan to act on: the one named with --run, else the most recent.
fn chosen_run(store: &db::Store, args: &Args) -> Result<i64> {
    match args.run {
        Some(id) => Ok(id),
        None => match store.latest_run()? {
            Some(id) => Ok(id),
            None => bail!("no completed scan in {} — run `lookingglass scan` first", args.db.display()),
        },
    }
}

/// Findings that carry a fix, in the order they are shown.
fn available_fixes(store: &db::Store, run_id: i64) -> Vec<(views::FindingView, fix::Fix)> {
    views::findings(&store.conn, run_id)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|f| {
            let parsed = fix::Fix::parse(&f.fix)?;
            Some((f, parsed))
        })
        .collect()
}

fn cmd_fixes(args: &Args) -> Result<()> {
    let store = db::Store::open(&args.db)?;
    let run_id = chosen_run(&store, args)?;
    let list = available_fixes(&store, run_id);
    if list.is_empty() {
        println!("Scan {run_id} found nothing this tool can change itself.");
        return Ok(());
    }
    println!("Fixes available from scan {run_id} — `lookingglass fix <n>` shows what each one does:\n");
    for (i, (f, _)) in list.iter().enumerate() {
        println!("{:>3}. [{}] {}", i + 1, f.severity, f.title);
    }
    println!(
        "\nSaved passwords, cards and addresses are never deleted, and extensions are \
         never removed, so those findings are advice only."
    );
    Ok(())
}

fn cmd_fix(args: &Args) -> Result<()> {
    let Some(which) = args.words.first() else {
        bail!("say which fix, e.g. `lookingglass fix 1` — `lookingglass fixes` lists them");
    };
    let which: usize = which
        .parse()
        .with_context(|| format!("{which} is not one of the numbers `lookingglass fixes` prints"))?;

    let mut store = db::Store::open(&args.db)?;
    let run_id = chosen_run(&store, args)?;
    let list = available_fixes(&store, run_id);
    let Some((finding, chosen)) = list.get(which.wrapping_sub(1)).cloned() else {
        bail!("there is no fix {which} in scan {run_id}; `lookingglass fixes` lists them");
    };

    let p = fix::preview(&chosen, &store, run_id);
    println!("{}\n", finding.title);
    println!("{}", p.title);
    for line in &p.lines {
        println!("  {line}");
    }
    for line in &p.kept {
        println!("  left alone: {line}");
    }
    if !p.blocked.is_empty() {
        for line in &p.blocked {
            println!("\nCannot do it: {line}");
        }
        return Ok(());
    }
    println!(
        "\n{}",
        if p.undoable {
            "This can be undone with `lookingglass undo <id>`."
        } else {
            "This cannot be undone."
        }
    );

    if !args.yes && !confirmed("Make this change?")? {
        println!("Left as it was.");
        return Ok(());
    }

    let outcome = fix::apply(&chosen, &mut store, run_id)?;
    let id = store.log_fix(Some(run_id), chosen.kind(), chosen.subject(), &outcome)?;
    println!("\n{}", outcome.summary);
    for line in &outcome.details {
        println!("  {line}");
    }
    if outcome.undo.is_some() {
        println!("\nChange {id}. Put it back with `lookingglass undo {id}`.");
    }
    println!("Scan again to see it in the figures.");
    Ok(())
}

/// Ask on the console. Anything but yes means no.
fn confirmed(question: &str) -> Result<bool> {
    use std::io::Write as _;
    print!("\n{question} [y/N] ");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim().to_lowercase().as_str(), "y" | "yes"))
}

fn cmd_applied(args: &Args) -> Result<()> {
    let store = db::Store::open(&args.db)?;
    let rows = views::applied_fixes(&store.conn, 200)?;
    if rows.is_empty() {
        println!("This tool has not changed anything.");
        return Ok(());
    }
    for r in &rows {
        let state = match (r.undone_at.is_some(), r.undo.is_empty()) {
            (true, _) => " (undone)",
            (false, true) => " (no way back)",
            (false, false) => "",
        };
        println!(
            "{:>4}  {}  {}{state}",
            r.id,
            crate::util::fmt_ts(r.applied_at),
            r.summary
        );
    }
    Ok(())
}

/// Every scan in the store, newest first.
fn cmd_scans(args: &Args) -> Result<()> {
    let store = db::Store::open(&args.db)?;
    let runs = views::run_totals(&store.conn)?;
    if runs.is_empty() {
        println!("No scans yet. `lookingglass scan` takes one.");
        return Ok(());
    }
    println!(
        "{:>4}  {:<20} {:>8} {:>8} {:>10} {:>9}",
        "scan", "when", "domains", "cookies", "storage", "findings"
    );
    for r in &runs {
        println!(
            "{:>4}  {:<20} {:>8} {:>8} {:>10} {:>9}",
            r.info.id,
            crate::util::fmt_ts(r.info.started_at),
            r.domains,
            r.cookies,
            crate::util::fmt_bytes(r.storage_bytes.max(0) as u64),
            format!("{} ({} high)", r.findings, r.high)
        );
    }
    println!(
        "\n`lookingglass delete-scan <n>` throws one away; `delete-scan old` keeps only the \
         newest."
    );
    Ok(())
}

/// Throw away a scan, or every scan but the newest. Nothing on the machine
/// changes: this only forgets what a scan recorded.
fn cmd_delete_scan(args: &Args) -> Result<()> {
    let Some(which) = args.words.first() else {
        bail!(
            "say which scan, e.g. `lookingglass delete-scan 3`, or `delete-scan old` to keep \
             only the newest — `lookingglass scans` lists them"
        );
    };

    let mut store = db::Store::open(&args.db)?;
    let runs = views::run_totals(&store.conn)?;
    if runs.is_empty() {
        println!("There are no scans to delete.");
        return Ok(());
    }

    let ids: Vec<i64> = if which == "old" || which == "all-but-newest" {
        runs.iter().skip(1).map(|r| r.info.id).collect()
    } else {
        let id: i64 = which
            .parse()
            .with_context(|| format!("{which} is not a scan number"))?;
        if !runs.iter().any(|r| r.info.id == id) {
            bail!("there is no scan {id} — `lookingglass scans` lists them");
        }
        vec![id]
    };

    if ids.is_empty() {
        println!("There is only one scan, and `old` keeps the newest. Nothing to do.");
        return Ok(());
    }

    for r in runs.iter().filter(|r| ids.contains(&r.info.id)) {
        println!(
            "Scan {} — {}: {} domains, {} cookies, {} findings, and the URLs it kept.",
            r.info.id,
            crate::util::fmt_ts(r.info.started_at),
            r.domains,
            r.cookies,
            r.findings
        );
    }
    println!(
        "\nNothing on this machine changes. Changes the tool has made are kept and stay in \
         `applied`. This cannot be undone."
    );
    if !args.yes && !confirmed(&format!("Delete {} scan(s)?", ids.len()))? {
        println!("Left alone.");
        return Ok(());
    }

    store.delete_runs(&ids)?;
    println!("Deleted {} scan(s).", ids.len());
    Ok(())
}

fn cmd_undo(args: &Args) -> Result<()> {
    let Some(id) = args.words.first() else {
        bail!("say which change, e.g. `lookingglass undo 3` — `lookingglass applied` lists them");
    };
    let id: i64 = id.parse().with_context(|| format!("{id} is not a change number"))?;

    let mut store = db::Store::open(&args.db)?;
    let Some(record) = views::applied_fix(&store.conn, id)? else {
        bail!("there is no change {id}");
    };
    if record.undone_at.is_some() {
        println!("Change {id} was already undone.");
        return Ok(());
    }
    if record.undo.is_empty() {
        bail!("change {id} left no way back");
    }

    println!("{}", record.summary);
    let message = fix::undo(&record.undo)?;
    store.mark_undone(id)?;
    println!("{message}");
    Ok(())
}

fn cmd_search(args: &Args) -> Result<()> {
    let text = args.words.join(" ");
    if text.trim().is_empty() {
        bail!("say what to look for, e.g. `lookingglass search insurance quote`");
    }
    let store = db::Store::open(&args.db)?;
    let run_id = match args.run {
        Some(id) => id,
        None => match store.latest_run()? {
            Some(id) => id,
            None => bail!("no completed scan in {} — run `lookingglass scan` first", args.db.display()),
        },
    };

    let kept = views::url_count(&store.conn, run_id).unwrap_or(0);
    if kept == 0 {
        println!(
            "Scan {run_id} kept domain totals only, so there are no pages to search. \
             Scan without --no-urls, or pick a scan with --run."
        );
        return Ok(());
    }

    // Ask for one more than will be printed, so a full page can say so
    // instead of claiming that is all there is.
    let mut hits = views::search_urls(&store.conn, run_id, &text, args.limit + 1)?;
    let more = hits.len() > args.limit;
    hits.truncate(args.limit);
    if more {
        println!(
            "First {} of the pages in scan {run_id} matching \"{text}\" \
             (of {kept} kept) — raise --limit to see more",
            hits.len()
        );
    } else {
        println!(
            "{} of the {kept} page(s) in scan {run_id} match \"{text}\"",
            hits.len()
        );
    }
    for h in &hits {
        let title = if h.title.is_empty() { "(no title)" } else { &h.title };
        println!("\n  {title}");
        println!("  {}", h.url);
        let mut note = format!(
            "  {} visit(s), last {}",
            h.visits,
            crate::util::fmt_ts(h.last_visit)
        );
        if !h.tracking_params.is_empty() {
            note.push_str(&format!(", tracking parameters: {}", h.tracking_params));
        }
        println!("{note}");
    }
    Ok(())
}

fn cmd_report(args: &Args) -> Result<()> {
    let store = db::Store::open(&args.db)?;
    let run_id = match args.run {
        Some(id) => id,
        None => match store.latest_run()? {
            Some(id) => id,
            None => bail!("no completed scan in {} — run `lookingglass scan` first", args.db.display()),
        },
    };
    let out = args
        .html
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join(format!("lookingglass-run-{run_id}.html")));

    report::write_html(&store.conn, run_id, &out)?;
    println!("Report: {}", out.display());
    if args.open {
        open_path(&out);
    }
    Ok(())
}

/// Hand a file to whatever Windows uses to open it.
fn open_path(path: &std::path::Path) {
    let _ = std::process::Command::new("explorer").arg(path).spawn();
}
