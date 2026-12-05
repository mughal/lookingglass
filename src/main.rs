//! Looking Glass — a local, read-only audit of what your browsers keep about you.
//!
//! Observability only: it reads browser profiles and a handful of registry
//! values, stores what it finds in its own SQLite database, and reports. It
//! never changes a browser setting, clears anything, or sends data anywhere.

// Hide the console window when the GUI starts from Explorer, but keep it for
// command-line use.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod analysis;
mod db;
mod gui;
mod model;
mod profiles;
mod report;
mod scan;
mod util;
mod views;
mod window_state;

use anyhow::{bail, Result};
use std::path::PathBuf;

const HELP: &str = r#"Looking Glass — local browser privacy audit (read-only)

USAGE
    lookingglass                      Open the desktop app
    lookingglass scan [options]       Scan now, write the database, print a summary
    lookingglass report [options]     Write an HTML report from the last scan
    lookingglass profiles             List the browser profiles that would be read
    lookingglass search <words>       Search page titles and URLs from the last scan
    lookingglass purge-urls [opts]    Delete the full-URL detail table, keep aggregates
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

Nothing in this tool writes to a browser profile or to the registry.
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
