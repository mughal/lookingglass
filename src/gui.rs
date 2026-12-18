//! The desktop app: a toolbar across the top, an Explorer-style
//! navigation pane down the left, and the selected view filling the rest.
//!
//! Scanning runs on a worker thread with its own database connection, so the
//! window stays responsive and progress appears as it happens.

use eframe::egui;
use egui_extras::{Column, TableBuilder};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};

use crate::db::Store;
use crate::scan::{ScanOptions, ScanSummary};
use crate::util::{fmt_bytes, fmt_ts};
use crate::views;

pub fn run(db_path: PathBuf) -> anyhow::Result<()> {
    // Where the window was last time, if that still fits the screen in front
    // of us; otherwise a size and position worked out from the monitor's work
    // area. Either way it opens fully on screen.
    let geometry_path = crate::window_state::path_for(&db_path);
    let g = crate::window_state::startup_geometry(&geometry_path);

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([g.w, g.h])
        .with_position([g.x, g.y])
        .with_min_inner_size([720.0, 480.0])
        .with_clamp_size_to_monitor_size(true)
        .with_title("Looking Glass — local browser privacy audit");
    if g.maximized {
        viewport = viewport.with_maximized(true);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "LookingGlass",
        options,
        Box::new(move |_cc| Ok(Box::new(App::new(db_path, geometry_path)))),
    )
    .map_err(|e| anyhow::anyhow!("starting the window: {e}"))
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Overview,
    Findings,
    /// Changes this tool has made, kept apart from the findings so a scan's
    /// figures and the work already done are never read as the same thing.
    Fixed,
    Domains,
    /// Full-text search over the page titles and URLs this scan kept.
    Search,
    Cookies,
    Storage,
    Extensions,
    Registry,
    Profiles,
    /// Every scan taken so far, and what changed between them.
    History,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Review {
    Open,
    High,
    Guided,
    All,
}

impl Review {
    fn matches(self, f: &views::FindingView, query: &str) -> bool {
        let included = match self {
            Self::All => true,
            Self::Open => !f.handled,
            Self::High => !f.handled && f.severity == "high",
            Self::Guided => !f.handled && crate::fix::Fix::parse(&f.fix).is_some(),
        };
        included
            && (query.is_empty()
                || [&f.title, &f.category, &f.detail, &f.subject, &f.action]
                    .iter()
                    .any(|text| text.to_lowercase().contains(query)))
    }
}

enum Msg {
    Progress(String),
    Done(Result<ScanSummary, String>),
}

#[derive(Default)]
struct Data {
    info: views::RunInfo,
    findings: Vec<views::FindingView>,
    domains: Vec<views::DomainRow>,
    cookies: Vec<views::CookieView>,
    storage: Vec<views::StorageView>,
    extensions: Vec<views::ExtensionView>,
    registry: Vec<views::RegistryView>,
    data_stores: Vec<views::DataStoreView>,
    profiles: Vec<views::ProfileView>,
    warnings: Vec<views::WarningView>,
    url_count: i64,
}

struct App {
    db_path: PathBuf,
    store: Option<Store>,
    run_id: Option<i64>,
    /// Every scan in the store, newest first, with its headline numbers.
    runs: Vec<views::RunTotals>,
    tab: Tab,
    data: Data,
    opts: ScanOptions,
    filter: String,
    review: Review,
    registry_attention: bool,
    purge_request: Option<i64>,
    trackers_only: bool,
    unvisited_only: bool,
    /// Navigation pane shown as icons only, like a collapsed Explorer pane.
    nav_collapsed: bool,
    /// Whether the folder of past scans is open in the navigation pane.
    nav_scans_open: bool,
    geometry_path: PathBuf,
    /// Last geometry written out, so a drag does not hit the disk every frame.
    saved_geometry: Option<crate::window_state::Geometry>,
    geometry_saved_at: f64,
    status: String,
    log: Vec<String>,
    worker: Option<Receiver<Msg>>,
    detail_host: Option<String>,
    detail_urls: Vec<views::UrlRow>,
    /// The search box's last answer, kept so the query runs on a change
    /// rather than on every frame.
    search_hits: Vec<views::UrlHit>,
    search_query: String,
    search_run: Option<i64>,
    /// A fix waiting for the person to say yes, with what it would change.
    pending: Option<Pending>,
    /// What the last change did, shown until it is dismissed.
    done: Option<Done>,
    /// A finding the person asked to have explained.
    explaining: Option<views::FindingView>,
    /// What is waiting to be deleted, once it is confirmed.
    confirm_delete: Option<DeleteWhat>,
    /// Fixes already carried out, newest first.
    applied: Vec<views::FixLogView>,
}

/// A fix the person has asked about but not yet confirmed.
struct Pending {
    fix: crate::fix::Fix,
    preview: crate::fix::Preview,
}

/// Which scans a confirmation is about.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DeleteWhat {
    One(i64),
    AllButNewest,
}

/// What just happened, so the window says it rather than leaving the person to
/// guess from a status line.
struct Done {
    title: String,
    summary: String,
    details: Vec<String>,
    /// The log entry to undo, when this one can be undone.
    undo_id: Option<i64>,
}

impl Tab {
    /// Icon, label. Icons are drawn from the fonts egui bundles, so no extra
    /// font or image assets are needed.
    fn icon(self) -> &'static str {
        match self {
            Tab::Overview => "\u{1F4CA}",   // bar chart
            Tab::Findings => "\u{26A0}",    // warning sign
            Tab::Fixed => "\u{2714}",       // check mark
            Tab::Domains => "\u{1F310}",    // globe
            Tab::Search => "\u{1F50D}",     // magnifier
            Tab::Cookies => "\u{1F36A}",    // cookie
            Tab::Storage => "\u{1F4E6}",    // package
            Tab::Extensions => "\u{1F527}", // wrench
            Tab::Registry => "\u{1F3F7}",   // label
            Tab::Profiles => "\u{1F464}",   // person
            Tab::History => "\u{1F553}",    // clock
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Findings => "Findings",
            Tab::Fixed => "Fixed",
            Tab::Domains => "Domains",
            Tab::Search => "Search",
            Tab::Cookies => "Cookies",
            Tab::Storage => "Site storage",
            Tab::Extensions => "Extensions",
            Tab::Registry => "Registry",
            Tab::Profiles => "Profiles",
            Tab::History => "Scans",
        }
    }

    const ALL: [Tab; 10] = [
        Tab::Overview,
        Tab::Findings,
        Tab::Fixed,
        Tab::Domains,
        Tab::Search,
        Tab::Cookies,
        Tab::Storage,
        Tab::Extensions,
        Tab::Registry,
        Tab::Profiles,
    ];
}

impl App {
    fn new(db_path: PathBuf, geometry_path: PathBuf) -> App {
        let mut app = App {
            db_path,
            geometry_path,
            saved_geometry: None,
            geometry_saved_at: 0.0,
            store: None,
            run_id: None,
            runs: Vec::new(),
            tab: Tab::Overview,
            data: Data::default(),
            opts: ScanOptions {
                keep_urls: false,
                ..Default::default()
            },
            filter: String::new(),
            review: Review::Open,
            registry_attention: false,
            purge_request: None,
            trackers_only: false,
            unvisited_only: false,
            nav_collapsed: false,
            nav_scans_open: true,
            status: String::new(),

            log: Vec::new(),
            worker: None,
            detail_host: None,
            detail_urls: Vec::new(),
            search_hits: Vec::new(),
            search_query: String::new(),
            search_run: None,
            pending: None,
            done: None,
            explaining: None,
            confirm_delete: None,
            applied: Vec::new(),
        };
        match Store::open(&app.db_path) {
            Ok(store) => {
                app.store = Some(store);
                app.reload_runs();
                if let Some(id) = app.runs.first().map(|r| r.info.id) {
                    app.load_run(id);
                } else {
                    app.status =
                        "No scan yet. Press “Scan now” to read this machine's browser profiles."
                            .into();
                }
            }
            Err(e) => app.status = format!("Could not open {}: {e:#}", app.db_path.display()),
        }
        app
    }

    fn reload_runs(&mut self) {
        if let Some(store) = &self.store {
            self.runs = views::run_totals(&store.conn).unwrap_or_default();
            self.applied = views::applied_fixes(&store.conn, 500).unwrap_or_default();
        }
    }

    /// Work out what a fix would change, and hold it until it is confirmed.
    fn ask_to_fix(&mut self, fix: crate::fix::Fix) {
        let (Some(store), Some(run_id)) = (&self.store, self.run_id) else {
            return;
        };
        let preview = crate::fix::preview(&fix, store, run_id);
        self.pending = Some(Pending { fix, preview });
    }

    /// Carry out the fix that was confirmed, and record it.
    fn run_fix(&mut self, fix: crate::fix::Fix) {
        let Some(store) = &mut self.store else { return };
        let run_id = self.run_id.unwrap_or_default();
        match crate::fix::apply(&fix, store, run_id) {
            Ok(outcome) => {
                let logged = store
                    .log_fix(Some(run_id), fix.kind(), fix.subject(), &outcome)
                    .ok();
                self.status = format!("{} — it is listed under Fixed.", outcome.summary);
                self.done = Some(Done {
                    title: "Done".into(),
                    summary: outcome.summary.clone(),
                    details: outcome.details.clone(),
                    undo_id: outcome.undo.as_ref().and(logged),
                });
            }
            Err(e) => {
                self.status = format!("Not done: {e:#}");
                self.done = Some(Done {
                    title: "Nothing was changed".into(),
                    summary: format!("{e:#}"),
                    details: vec![
                        "Everything is as it was. If a browser holds the file, close it and \
                         try again."
                            .into(),
                    ],
                    undo_id: None,
                });
            }
        }
        self.reload_runs();
        // The findings for the open scan now know this one is dealt with.
        if let Some(id) = self.run_id {
            if let Some(store) = &self.store {
                self.data.findings = views::findings(&store.conn, id).unwrap_or_default();
            }
        }
    }

    fn undo_fix(&mut self, id: i64) {
        let Some(store) = &mut self.store else { return };
        let record = match views::applied_fix(&store.conn, id) {
            Ok(Some(r)) => r,
            _ => return,
        };
        if record.undo.is_empty() {
            self.status = "That one left no way back.".into();
            return;
        }
        match crate::fix::undo(&record.undo) {
            Ok(msg) => {
                let _ = store.mark_undone(id);
                self.status = format!("Put back: {msg}");
                self.done = Some(Done {
                    title: "Put back".into(),
                    summary: msg,
                    details: vec![record.summary.clone()],
                    undo_id: None,
                });
            }
            Err(e) => {
                self.status = format!("Could not undo it: {e:#}");
                self.done = Some(Done {
                    title: "Could not put it back".into(),
                    summary: format!("{e:#}"),
                    details: vec![
                        "The backup is still in the backups folder beside the database.".into(),
                    ],
                    undo_id: None,
                });
            }
        }
        self.reload_runs();
        if let Some(run) = self.run_id {
            if let Some(store) = &self.store {
                self.data.findings = views::findings(&store.conn, run).unwrap_or_default();
            }
        }
    }

    fn load_run(&mut self, run_id: i64) {
        let Some(store) = &self.store else { return };
        let conn = &store.conn;
        let mut d = Data::default();
        if let Ok(info) = views::run_info(conn, run_id) {
            d.info = info;
        }
        d.findings = views::findings(conn, run_id).unwrap_or_default();
        d.domains = views::domains(conn, run_id).unwrap_or_default();
        d.cookies = views::cookies(conn, run_id).unwrap_or_default();
        d.storage = views::storage(conn, run_id).unwrap_or_default();
        d.extensions = views::extensions(conn, run_id).unwrap_or_default();
        d.registry = views::registry(conn, run_id).unwrap_or_default();
        d.data_stores = views::data_stores(conn, run_id).unwrap_or_default();
        d.profiles = views::profiles(conn, run_id).unwrap_or_default();
        d.warnings = views::warnings(conn, run_id).unwrap_or_default();
        d.url_count = views::url_count(conn, run_id).unwrap_or(0);
        self.filter.clear();
        self.review = Review::Open;
        self.registry_attention = false;
        self.data = d;
        self.run_id = Some(run_id);
        self.detail_host = None;
        self.detail_urls.clear();
        // Answers belong to the scan they came from.
        self.search_run = None;
    }

    fn start_scan(&mut self) {
        if self.worker.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let db_path = self.db_path.clone();
        let opts = self.opts.clone();
        self.log.clear();
        self.status = "Scanning…".into();

        std::thread::spawn(move || {
            let tx_progress = tx.clone();
            let progress = move |msg: String| {
                let _ = tx_progress.send(Msg::Progress(msg));
            };
            let result = Store::open(&db_path)
                .and_then(|mut store| crate::scan::run(&mut store, &opts, &progress))
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Msg::Done(result));
        });

        self.worker = Some(rx);
    }

    fn pump_worker(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.worker else { return };
        let mut finished: Option<Result<ScanSummary, String>> = None;
        loop {
            match rx.try_recv() {
                Ok(Msg::Progress(m)) => {
                    self.log.push(m);
                    if self.log.len() > 400 {
                        self.log.drain(..200);
                    }
                }
                Ok(Msg::Done(r)) => {
                    finished = Some(r);
                    break;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    finished = Some(Err("the scan thread stopped unexpectedly".into()));
                    break;
                }
            }
        }

        if let Some(result) = finished {
            self.worker = None;
            match result {
                Ok(s) => {
                    self.status = format!(
                        "Scan {} finished in {} ms: {} profiles, {} cookies, {} storage origins, {} findings.",
                        s.run_id,
                        s.elapsed_ms,
                        s.profiles,
                        s.cookie_rows,
                        s.storage_rows,
                        s.findings
                    );
                    self.reload_runs();
                    self.load_run(s.run_id);
                    self.tab = Tab::Overview;
                }
                Err(e) => self.status = format!("Scan failed: {e}"),
            }
        }

        if self.worker.is_some() {
            // Keep the progress list moving while the worker runs.
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
    }

    fn export_html(&mut self) {
        let Some(run_id) = self.run_id else { return };
        let Some(store) = &self.store else { return };
        let out = std::env::temp_dir().join(format!("lookingglass-run-{run_id}.html"));
        match crate::report::write_html(&store.conn, run_id, &out) {
            Ok(()) => {
                self.status = format!("Report written to {}", out.display());
                let _ = std::process::Command::new("explorer").arg(&out).spawn();
            }
            Err(e) => self.status = format!("Could not write the report: {e:#}"),
        }
    }

    fn purge_urls(&mut self, run: i64) {
        let Some(store) = &mut self.store else { return };
        match store.purge_urls(Some(run)) {
            Ok(n) => {
                self.status = format!("Deleted {n} stored URLs; domain totals kept.");
                if let Some(id) = self.run_id {
                    self.load_run(id);
                }
            }
            Err(e) => self.status = format!("Could not purge URLs: {e:#}"),
        }
    }

    fn show_urls_for(&mut self, host: &str) {
        let Some(store) = &self.store else { return };
        let Some(run_id) = self.run_id else { return };
        self.detail_urls = views::urls_for_host(&store.conn, run_id, host).unwrap_or_default();
        self.detail_host = Some(host.to_string());
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.pump_worker(ui.ctx());
        self.remember_geometry(ui.ctx());

        egui::Panel::top("toolbar").show(ui, |ui| self.ui_toolbar(ui));

        let nav_width = if self.nav_collapsed { 48.0 } else { 186.0 };
        egui::Panel::left("nav")
            .resizable(!self.nav_collapsed)
            .default_size(nav_width)
            .size_range(if self.nav_collapsed {
                egui::Rangef::new(48.0, 48.0)
            } else {
                egui::Rangef::new(150.0, 320.0)
            })
            .show(ui, |ui| self.ui_nav(ui));

        egui::Panel::bottom("status").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if self.worker.is_some() {
                    ui.spinner();
                }
                ui.label(egui::RichText::new(&self.status).weak());
            });
            if self.worker.is_some() {
                if let Some(last) = self.log.last() {
                    ui.label(egui::RichText::new(last).weak().small());
                }
            }
            ui.add_space(4.0);
        });

        self.ui_fix_dialog(ui.ctx());
        self.ui_done_dialog(ui.ctx());
        self.ui_explain_dialog(ui.ctx());
        self.ui_delete_dialog(ui.ctx());
        if let Some(run) = self.purge_request {
            egui::Modal::new(egui::Id::unique("remove-pages")).show(ui.ctx(), |ui| {
                ui.set_max_width(390.0);
                ui.heading(format!("Forget saved pages from scan {run}?"));
                ui.label("This permanently removes page titles and full URLs from this scan in Looking Glass. Browser history, registry records, domain totals, reports and other scans stay unchanged.");
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() { self.purge_request = None; }
                    if ui.button("Delete saved pages").clicked() {
                        self.purge_request = None;
                        self.purge_urls(run);
                    }
                });
            });
        }

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Overview => self.ui_overview(ui),
            Tab::Findings => self.ui_findings(ui),
            Tab::Fixed => self.ui_fixed(ui),
            Tab::Domains => self.ui_domains(ui),
            Tab::Search => self.ui_search(ui),
            Tab::Cookies => self.ui_cookies(ui),
            Tab::Storage => self.ui_storage(ui),
            Tab::Extensions => self.ui_extensions(ui),
            Tab::Registry => self.ui_registry(ui),
            Tab::Profiles => self.ui_profiles(ui),
            Tab::History => self.ui_history(ui),
        });
    }
}

impl App {
    /// Ask before changing anything: what will change, what will not, and
    /// anything standing in the way.
    fn ui_fix_dialog(&mut self, ctx: &egui::Context) {
        let Some(pending) = &self.pending else { return };
        let fix = pending.fix.clone();
        let p = pending.preview.clone();
        let mut close = false;
        let mut go = false;

        egui::Window::new("Make this change")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(560.0);
                ui.label(egui::RichText::new(&p.title).strong().size(15.0));
                ui.add_space(8.0);

                for line in &p.lines {
                    ui.label(line);
                }
                if !p.kept.is_empty() {
                    ui.add_space(8.0);
                    ui.label(egui::RichText::new("Left alone").weak().small());
                    for line in &p.kept {
                        ui.label(egui::RichText::new(line).weak().small());
                    }
                }
                if !p.blocked.is_empty() {
                    ui.add_space(8.0);
                    for line in &p.blocked {
                        ui.label(egui::RichText::new(line).color(severity_color(ui, "high")));
                    }
                }

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let ready = p.blocked.is_empty();
                    if ui
                        .add_enabled(ready, egui::Button::new("Make the change"))
                        .clicked()
                    {
                        go = true;
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                    if ready {
                        ui.label(
                            egui::RichText::new(if p.undoable {
                                "This can be undone from the Overview."
                            } else {
                                "This cannot be undone."
                            })
                            .weak()
                            .small(),
                        );
                    }
                });
            });

        if close {
            self.pending = None;
        }
        if go {
            self.run_fix(fix);
        }
    }

    /// Keep the window's size and position on disk so the next run opens where
    /// this one was left. Writes are throttled, so dragging does not hit the
    /// disk every frame.
    fn remember_geometry(&mut self, ctx: &egui::Context) {
        let (outer, inner, maximized) = ctx.input(|i| {
            let v = i.viewport();
            (v.outer_rect, v.inner_rect, v.maximized.unwrap_or(false))
        });
        let (Some(outer), Some(inner)) = (outer, inner) else {
            return;
        };

        let now = ctx.input(|i| i.time);
        let current = crate::window_state::Geometry {
            x: outer.min.x,
            y: outer.min.y,
            w: inner.width(),
            h: inner.height(),
            maximized,
        };

        let changed = match self.saved_geometry {
            None => true,
            Some(prev) => {
                prev.maximized != current.maximized
                    || (prev.x - current.x).abs() > 1.0
                    || (prev.y - current.y).abs() > 1.0
                    || (prev.w - current.w).abs() > 1.0
                    || (prev.h - current.h).abs() > 1.0
            }
        };

        if changed && now - self.geometry_saved_at > 1.5 {
            crate::window_state::save(&self.geometry_path, current);
            self.saved_geometry = Some(current);
            self.geometry_saved_at = now;
        }
    }

    /// Actions and search for the selected view.
    fn ui_toolbar(&mut self, ui: &mut egui::Ui) {
        let button = |label: &str| {
            egui::Button::new(egui::RichText::new(label).size(14.0))
                .min_size(egui::vec2(40.0, 30.0))
        };
        ui.add_space(5.0);
        ui.horizontal_wrapped(|ui| {
            let scanning = self.worker.is_some();

            if ui
                .add_enabled(
                    !scanning,
                    egui::Button::new(
                        egui::RichText::new(if scanning { "Scanning…" } else { "Scan now" })
                            .color(egui::Color32::WHITE)
                            .strong(),
                    )
                    .min_size(egui::vec2(100.0, 30.0))
                    .fill(egui::Color32::from_rgb(15, 107, 105))
                    .stroke(egui::Stroke::NONE),
                )
                .on_hover_text("Scan now — read every browser profile on this machine")
                .clicked()
            {
                self.start_scan();
            }

            let has_run = self.run_id.is_some();
            if ui
                .add_enabled(has_run, button("Export report"))
                .on_hover_text("Export this scan as a standalone HTML report, and open it")
                .clicked()
            {
                self.export_html();
            }

            if ui
                .add_enabled(
                    !scanning && self.data.url_count > 0,
                    button("Forget pages…"),
                )
                .on_hover_text(format!(
                    "Purge the {} stored full URLs — domain totals and findings are kept",
                    self.data.url_count
                ))
                .clicked()
            {
                self.purge_request = self.run_id;
            }

            ui.separator();

            ui.menu_button("Scan options", |ui| {
                ui.label(
                    egui::RichText::new("What the next scan collects")
                        .weak()
                        .small(),
                );
                ui.checkbox(&mut self.opts.keep_urls, "Keep full URLs")
                    .on_hover_text(
                        "Off: store per-domain totals only. On: keep a URL table you can drill \
                         into, and purge whenever you like.",
                    );
                ui.checkbox(&mut self.opts.include_history, "History");
                ui.checkbox(&mut self.opts.include_cookies, "Cookie metadata");
                ui.checkbox(&mut self.opts.include_storage, "Site storage");
                ui.checkbox(&mut self.opts.include_extensions, "Extensions");
                ui.checkbox(
                    &mut self.opts.include_data_stores,
                    "Password and autofill counts",
                );
                ui.checkbox(&mut self.opts.include_registry, "Registry values");
            })
            .response
            .on_hover_text("What the next scan collects");

            ui.separator();

            if matches!(
                self.tab,
                Tab::Findings | Tab::Registry | Tab::Cookies | Tab::Domains | Tab::Search
            ) {
                let hint = match self.tab {
                    Tab::Cookies => "domain or cookie name",
                    Tab::Domains => "domain or operator",
                    Tab::Search => "words in a page title or URL",
                    Tab::Findings => "Search findings",
                    _ => "Search settings",
                };
                ui.add(
                    egui::TextEdit::singleline(&mut self.filter)
                        .hint_text(hint)
                        .desired_width(190.0),
                );
                if !self.filter.is_empty()
                    && ui
                        .small_button(egui::RichText::new("\u{2716}"))
                        .on_hover_text("Clear the filter")
                        .clicked()
                {
                    self.filter.clear();
                }
            }

            if self.runs.len() > 1 {
                ui.separator();
                let current = self.run_id.unwrap_or_default();
                egui::ComboBox::from_id_salt("run-picker")
                    .selected_text(format!("scan {current}"))
                    .show_ui(ui, |ui| {
                        let ids: Vec<(i64, String)> = self
                            .runs
                            .iter()
                            .map(|r| {
                                (
                                    r.info.id,
                                    format!("scan {} — {}", r.info.id, fmt_ts(r.info.started_at)),
                                )
                            })
                            .collect();
                        for (id, label) in ids {
                            if ui.selectable_label(current == id, label).clicked() {
                                self.load_run(id);
                            }
                        }
                    })
                    .response
                    .on_hover_text("Compare an earlier scan");
            }
        });
        ui.add_space(5.0);
    }

    /// The navigation pane: one row per view, and a folder of past scans.
    ///
    /// The rows are painted rather than built from a button, so the icons sit
    /// in one column, the labels in another and the counts line up on the
    /// right, the way Explorer's pane does. A button centres its content when
    /// it is given more width than it needs, which left the icons scattered.
    fn ui_nav(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);

        // Guillemets rather than a hamburger: U+2630 is in the bundled fonts'
        // tables but did not render, and these are plain text that always will.
        let toggle = if self.nav_collapsed {
            "\u{00BB}"
        } else {
            "\u{00AB}"
        };
        if ui
            .selectable_label(false, egui::RichText::new(toggle).size(16.0))
            .on_hover_text(if self.nav_collapsed {
                "Show labels"
            } else {
                "Icons only"
            })
            .clicked()
        {
            self.nav_collapsed = !self.nav_collapsed;
        }

        ui.add_space(4.0);
        ui.separator();
        ui.add_space(4.0);

        let collapsed = self.nav_collapsed;

        egui::ScrollArea::vertical().show(ui, |ui| {
            for tab in Tab::ALL {
                let selected = self.tab == tab;
                let count = self.nav_count(tab);
                let row = NavRow {
                    icon: tab.icon(),
                    label: tab.label(),
                    count,
                    selected,
                    depth: 0,
                    twisty: None,
                    collapsed,
                };
                let mut response = nav_row(ui, &row);
                if collapsed {
                    response = response.on_hover_text(match count {
                        Some(n) => format!("{} ({n})", tab.label()),
                        None => tab.label().to_string(),
                    });
                }
                if response.clicked() {
                    if self.tab != tab {
                        self.filter.clear();
                    }
                    self.tab = tab;
                }
            }

            if self.runs.is_empty() {
                return;
            }

            // Past scans as a folder you can open, with one folder per scan.
            // The open one is the scan every other view is showing.
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(4.0);

            let folder = NavRow {
                icon: if self.nav_scans_open {
                    "\u{1F4C2}"
                } else {
                    "\u{1F4C1}"
                },
                label: "Previous scans",
                count: Some(self.runs.len() as i64),
                selected: false,
                depth: 0,
                twisty: Some(self.nav_scans_open),
                collapsed,
            };
            if nav_row(ui, &folder)
                .on_hover_text(if self.nav_scans_open {
                    "Hide the earlier scans"
                } else {
                    "Show the earlier scans"
                })
                .clicked()
            {
                self.nav_scans_open = !self.nav_scans_open;
            }

            // A column of identical folder icons says nothing, so the scans
            // themselves are listed only when the pane shows labels.
            if self.nav_scans_open && !collapsed {
                let current = self.run_id;
                let mut want: Option<i64> = None;
                let mut kill: Option<i64> = None;

                for r in self.runs.iter().take(12) {
                    let open = current == Some(r.info.id);
                    let label = if collapsed {
                        format!("{}", r.info.id)
                    } else {
                        format!("{}  {}", r.info.id, fmt_ts_short(r.info.started_at))
                    };
                    let row = NavRow {
                        icon: if open { "\u{1F4C2}" } else { "\u{1F4C1}" },
                        label: &label,
                        count: None,
                        selected: open,
                        depth: 1,
                        twisty: None,
                        collapsed,
                    };
                    let response = nav_row(ui, &row).on_hover_text(format!(
                        "Open scan {} — {}\n{} domains, {} cookies, {} findings\n\
                         Right-click to delete it",
                        r.info.id,
                        fmt_ts(r.info.started_at),
                        r.domains,
                        r.cookies,
                        r.findings
                    ));
                    if response.clicked() {
                        want = Some(r.info.id);
                    }
                    response.context_menu(|ui| {
                        if ui.button("Open this scan").clicked() {
                            want = Some(r.info.id);
                            ui.close();
                        }
                        if ui.button("Delete this scan").clicked() {
                            kill = Some(r.info.id);
                            ui.close();
                        }
                    });
                }

                if self.runs.len() > 12 {
                    let more = format!("and {} older", self.runs.len() - 12);
                    let row = NavRow {
                        icon: "\u{00B7}",
                        label: &more,
                        count: None,
                        selected: false,
                        depth: 1,
                        twisty: None,
                        collapsed,
                    };
                    if nav_row(ui, &row).clicked() {
                        self.tab = Tab::History;
                    }
                }

                if let Some(id) = want {
                    self.load_run(id);
                }
                if let Some(id) = kill {
                    self.confirm_delete = Some(DeleteWhat::One(id));
                }
            }

            let row = NavRow {
                icon: Tab::History.icon(),
                label: "All scans",
                count: Some(self.runs.len() as i64),
                selected: self.tab == Tab::History,
                depth: 0,
                twisty: None,
                collapsed,
            };
            if nav_row(ui, &row)
                .on_hover_text("Every scan, and what changed between them")
                .clicked()
            {
                self.tab = Tab::History;
            }
        });
    }
    /// The number shown beside a navigation row.
    fn nav_count(&self, tab: Tab) -> Option<i64> {
        let d = &self.data;
        let n = match tab {
            Tab::Overview => return None,
            Tab::Findings => d.findings.iter().filter(|f| !f.handled).count(),
            Tab::Fixed => self
                .applied
                .iter()
                .filter(|f| f.undone_at.is_none())
                .count(),
            Tab::Domains => d.domains.len(),
            Tab::Search => return None,
            Tab::Cookies => d.cookies.len(),
            Tab::Storage => d.storage.len(),
            Tab::Extensions => d.extensions.len(),
            Tab::Registry => d.registry.len(),
            Tab::Profiles => d.profiles.len(),
            Tab::History => self.runs.len(),
        };
        if n == 0 { None } else { Some(n as i64) }
    }
}

impl App {
    fn ui_overview(&mut self, ui: &mut egui::Ui) {
        let d = &self.data;
        let trackers = d.domains.iter().filter(|x| x.is_tracker()).count();
        let unvisited = d.domains.iter().filter(|x| x.is_third_party_only()).count();
        let storage_total: i64 = d.storage.iter().map(|s| s.size_bytes).sum();
        let visits: i64 = d.domains.iter().map(|x| x.visits).sum();
        let cross_site = d.cookies.iter().filter(|c| c.samesite == "None").count();
        let open = d.findings.iter().filter(|f| !f.handled).count();
        let high = d
            .findings
            .iter()
            .filter(|f| Review::High.matches(f, ""))
            .count();
        let mut scan = false;
        let mut wanted: Option<crate::fix::Fix> = None;
        let mut explain: Option<views::FindingView> = None;
        let mut show_fixed = false;

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(4.0);
            if self.run_id.is_none() {
                ui.add_space(18.0);
                ui.heading("What do your browsers remember?");
                ui.add_space(8.0);
                ui.label("Check the browser profiles on this Windows account and selected Windows registry settings. Results stay on this computer.");
                ui.add_space(16.0);
                for (title, detail) in [
                    ("1   See what’s stored", "Find cookies, site data and extensions. Saved passwords and cards are counted only."),
                    ("2   Review privacy concerns", "See why an item was flagged and decide whether you recognise it."),
                    ("3   Choose what to change", "Preview supported changes before confirming. Look under Fixed for undo options.")
                ] {
                    egui::Frame::group(ui.style()).inner_margin(14).corner_radius(9).show(ui,|ui|{
                        ui.set_width(ui.available_width());
                        ui.strong(title);
                        ui.label(detail);
                    });
                    ui.add_space(6.0);
                }
                ui.checkbox(&mut self.opts.keep_urls,"Save full page URLs and titles for search");
                ui.label("Use Scan options to choose what to check. Scanning leaves your browsers and registry unchanged.");
                scan = ui.add_enabled(self.worker.is_none(),egui::Button::new("Start privacy scan").min_size(egui::vec2(165.0,36.0))).clicked();
                return;
            }

            ui.label(
                egui::RichText::new(format!(
                    "Scan {} · {} · {} profile(s)",
                    d.info.id,
                    fmt_ts(d.info.started_at),
                    d.info.profiles_scanned
                ))
                .weak(),
            );
            ui.add_space(10.0);

            egui::Frame::group(ui.style()).inner_margin(14).corner_radius(10).show(ui, |ui|{
                ui.set_width(ui.available_width());
                ui.heading(format!("{open} open findings   ·   {high} high priority"));
                ui.label("These are clues to review. A flag alone cannot tell you whether a site misused your data.");
                if d.info.profiles_scanned == 0 { ui.strong("No browser profiles were scanned."); }
                if !d.warnings.is_empty() && ui.link(format!("View {} scan warnings in Profiles",d.warnings.len())).clicked(){self.tab=Tab::Profiles;}
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui|{
                    for (label, mode) in [("Review findings",Review::Open),("High priority",Review::High),("Guided fixes",Review::Guided)]{
                        if ui.button(label).clicked(){self.filter.clear();self.review=mode;self.tab=Tab::Findings;}
                    }
                });
            });
            ui.add_space(14.0);
            ui.strong("What this scan recorded");
            ui.add_space(6.0);
            let cards: Vec<(String, &str)> = vec![
                (d.domains.len().to_string(), "domains seen"),
                (trackers.to_string(), "tracker domains"),
                (unvisited.to_string(), "no visits recorded"),
                (d.cookies.len().to_string(), "cookies"),
                (cross_site.to_string(), "cross-site cookies"),
                (fmt_bytes(storage_total.max(0) as u64), "site storage"),
                (visits.to_string(), "page visits"),
                (d.extensions.len().to_string(), "extensions"),
                (d.registry.len().to_string(), "registry settings"),
            ];

            // Fixed-width cards, as many per row as the window can hold.
            // A content-sized grid squeezed the columns until the figures
            // themselves wrapped, so 1660 read as "16" above "60"; and
            // horizontal_wrapped cannot measure a framed card before drawing
            // it, so the row ran off the edge instead of wrapping.
            const CARD_PITCH: f32 = 184.0;
            let columns = ((ui.available_width() / CARD_PITCH).floor() as usize).max(1);
            egui::Grid::new("overview-cards")
                .num_columns(columns)
                .spacing([12.0, 12.0])
                .show(ui, |ui| {
                    for (i, (value, label)) in cards.iter().enumerate() {
                        stat_card(ui, value, label);
                        if (i + 1) % columns == 0 {
                            ui.end_row();
                        }
                    }
                });

            // The shortest answer to "so what should I do?": the actions behind
            // the findings that matter most, each one said once, and with
            // anything already dealt with left out.
            let todo = views::top_actions(&d.findings, 5);
            if !todo.is_empty() {
                ui.add_space(20.0);
                ui.heading("What to do");
                ui.label(
                    egui::RichText::new(
                        "Click a step to see what the risk actually is. Where the tool can \
                         carry one out, the button says what it would change and asks first.",
                    )
                    .weak()
                    .small(),
                );
                ui.add_space(6.0);
                for (i, f) in todo.iter().enumerate() {
                    let color = severity_color(ui, &f.severity);
                    ui.horizontal_top(|ui| {
                        ui.label(
                            egui::RichText::new(format!("{}.", i + 1))
                                .color(color)
                                .strong(),
                        );
                        ui.vertical(|ui| {
                            if ui
                                .add(
                                    egui::Label::new(egui::RichText::new(&f.title).strong())
                                        .sense(egui::Sense::click()),
                                )
                                .on_hover_text("What the risk is, and what to do about it")
                                .clicked()
                            {
                                explain = Some((*f).clone());
                            }
                            ui.label(&f.action);
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if ui
                                    .small_button("\u{2139} Why this matters")
                                    .clicked()
                                {
                                    explain = Some((*f).clone());
                                }
                                if let Some(fix) = crate::fix::Fix::parse(&f.fix) {
                                    if ui
                                        .button(fix.button_label())
                                        .on_hover_text(
                                            "Shows what would change and asks before doing it",
                                        )
                                        .clicked()
                                    {
                                        wanted = Some(fix);
                                    }
                                }
                            });
                        });
                    });
                    ui.add_space(8.0);
                }
            }

            if !self.applied.is_empty() {
                let live = self
                    .applied
                    .iter()
                    .filter(|f| f.undone_at.is_none())
                    .count();
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("{live} change(s) already made"))
                            .strong(),
                    );
                    if ui.button("See what was changed").clicked() {
                        show_fixed = true;
                    }
                });
                ui.label(
                    egui::RichText::new(
                        "They are listed under Fixed, each with a way back where there is \
                         one. A finding dealt with there drops out of the list above, so the \
                         same job is never asked for twice.",
                    )
                    .weak()
                    .small(),
                );
            }

            if !d.data_stores.is_empty() {
                ui.add_space(18.0);
                ui.heading("Sensitive data stored locally");
                ui.label(
                    egui::RichText::new(
                        "Counts only — no passwords, card numbers or form values were read, and \
                         nothing was decrypted.",
                    )
                    .weak()
                    .small(),
                );
                ui.add_space(4.0);
                for s in &d.data_stores {
                    ui.horizontal_top(|ui| {
                        ui.label(
                            egui::RichText::new(format!("{}", s.item_count))
                                .strong()
                                .size(16.0),
                        );
                        ui.vertical(|ui| {
                            ui.label(format!("{} — {}", s.store.replace('_', " "), s.profile));
                            ui.label(egui::RichText::new(&s.note).weak().small());
                        });
                    });
                    ui.add_space(4.0);
                }
            }

            if !self.log.is_empty() {
                ui.add_space(18.0);
                ui.collapsing("Scan log", |ui| {
                    for line in self.log.iter().rev().take(60) {
                        ui.label(egui::RichText::new(line).weak().small());
                    }
                });
            }
        });

        if let Some(fix) = wanted {
            self.ask_to_fix(fix);
        }
        if let Some(f) = explain {
            self.explaining = Some(f);
        }
        if scan {
            self.start_scan();
        }
        if show_fixed {
            self.tab = Tab::Fixed;
        }
    }

    fn ui_findings(&mut self, ui: &mut egui::Ui) {
        let mut wanted: Option<crate::fix::Fix> = None;
        let mut explain: Option<views::FindingView> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Review findings");
            ui.label("Start with items you don’t recognise. Guided fixes show a preview before you decide.");
            ui.horizontal_wrapped(|ui|{
                for (mode,label) in [(Review::Open,"Open"),(Review::High,"High priority"),(Review::Guided,"Guided fixes"),(Review::All,"All including fixed")] {
                    ui.selectable_value(&mut self.review, mode,label);
                }
            });
            let query = self.filter.trim().to_lowercase();
            let rows: Vec<_> = self.data.findings.iter().filter(|f|self.review.matches(f,&query)).collect();
            if rows.is_empty() {
                ui.label(if self.run_id.is_none() {"Choose Scan now to check your browsers."} else if self.data.findings.is_empty() {"No findings recorded. Check Profiles for scan warnings."} else {"No findings match this view."});
                if !self.data.findings.is_empty() && ui.button("Show all findings").clicked(){ self.filter.clear();self.review=Review::All; }
                return;
            }
            ui.add_space(8.0);
            // Inside a horizontal layout a column has no width of its own, so
            // the text would run off the edge instead of wrapping. Measure
            // first, and hand the column what is left after the badge.
            let text_width = (ui.available_width() - 86.0).max(260.0);

            for f in rows {
                let color = severity_color(ui, &f.severity);
                ui.horizontal_top(|ui| {
                    ui.label(
                        egui::RichText::new(f.severity.to_uppercase())
                            .color(color)
                            .strong()
                            .small(),
                    );
                    ui.vertical(|ui| {
                        ui.set_max_width(text_width);
                        ui.label(egui::RichText::new(&f.category).weak().small());
                        if ui
                            .add(
                                egui::Label::new(egui::RichText::new(&f.title).strong())
                                    .sense(egui::Sense::click()),
                            )
                            .on_hover_text("What the risk is, and what to do about it")
                            .clicked()
                        {
                            explain = Some(f.clone());
                        }
                        ui.label(egui::RichText::new(&f.detail).weak());
                        if !f.action.is_empty() {
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                ui.label(
                                    egui::RichText::new("\u{1F4A1} What to do")
                                        .color(color)
                                        .strong()
                                        .small(),
                                );
                                ui.label(egui::RichText::new(&f.action).small());
                            });
                        }
                        ui.add_space(5.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui.small_button("\u{2139} Why this matters").clicked() {
                                explain = Some(f.clone());
                            }
                            if f.handled {
                                // The figures are the scan's, so this finding is
                                // still here; the work, though, is done.
                                ui.label(
                                    egui::RichText::new("\u{2714} Done since this scan")
                                        .color(severity_color(ui, "ok"))
                                        .small(),
                                )
                                .on_hover_text(
                                    "This tool carried this one out. It is listed under Fixed, \
                                     and the next scan will not report it.",
                                );
                            } else if let Some(fix) = crate::fix::Fix::parse(&f.fix) {
                                if ui
                                    .button(fix.button_label())
                                    .on_hover_text(
                                        "Shows what would change and asks before doing it",
                                    )
                                    .clicked()
                                {
                                    wanted = Some(fix);
                                }
                            }
                        });
                    });
                });
                ui.add_space(10.0);
                ui.separator();
            }
        });

        if let Some(fix) = wanted {
            self.ask_to_fix(fix);
        }
        if let Some(f) = explain {
            self.explaining = Some(f);
        }
    }

    /// Every scan, newest first, with the change from the scan before it.
    /// Clicking a row loads that scan into every other view.
    fn ui_history(&mut self, ui: &mut egui::Ui) {
        if self.runs.is_empty() {
            ui.label("No scans yet.");
            return;
        }
        let mut bulk = false;

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(
                    "Click a scan to load it. The arrows compare each scan with the one \
                     before it, so you can see what a change of settings did.",
                )
                .weak()
                .small(),
            );
            if self.runs.len() > 1
                && ui
                    .small_button("Delete all but the newest")
                    .on_hover_text("Throws away the older scans and keeps the latest one")
                    .clicked()
            {
                bulk = true;
            }
        });
        ui.add_space(6.0);
        let current = self.run_id;
        let runs = self.runs.clone();
        let mut want: Option<i64> = None;
        let mut delete: Option<i64> = None;

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            // Widths are given, not measured: `auto` columns grew to fill the
            // whole table and left nothing for the last one, so the delete
            // button was pushed off the right edge. Each is still draggable.
            .column(Column::initial(52.0).at_least(44.0))
            .column(Column::initial(142.0).at_least(96.0))
            .column(Column::initial(62.0).at_least(56.0))
            .column(Column::initial(100.0).at_least(72.0))
            .column(Column::initial(100.0).at_least(72.0))
            .column(Column::initial(124.0).at_least(80.0))
            .column(Column::initial(84.0).at_least(64.0))
            .column(Column::initial(152.0).at_least(96.0))
            .column(Column::initial(76.0).at_least(56.0))
            .column(Column::exact(44.0))
            .header(20.0, |mut h| {
                for label in [
                    "Scan",
                    "When",
                    "Profiles",
                    "Domains",
                    "Cookies",
                    "Storage",
                    "Extensions",
                    "Findings",
                    "Warnings",
                    "",
                ] {
                    h.col(|ui| {
                        ui.strong(label);
                    });
                }
            })
            .body(|body| {
                body.rows(22.0, runs.len(), |mut row| {
                    let i = row.index();
                    let r = &runs[i];
                    // The store lists runs newest first, so the one to compare
                    // against is the next row down.
                    let prev = runs.get(i + 1);
                    let selected = current == Some(r.info.id);

                    row.col(|ui| {
                        let label = if selected {
                            egui::RichText::new(format!("{}", r.info.id)).strong()
                        } else {
                            egui::RichText::new(format!("{}", r.info.id))
                        };
                        if ui.add(egui::Button::selectable(selected, label)).clicked() {
                            want = Some(r.info.id);
                        }
                    });
                    row.col(|ui| {
                        ui.label(fmt_ts(r.info.started_at));
                    });
                    row.col(|ui| {
                        ui.label(r.info.profiles_scanned.to_string());
                    });
                    row.col(|ui| {
                        delta_cell(ui, r.domains, prev.map(|p| p.domains), false);
                    });
                    row.col(|ui| {
                        delta_cell(ui, r.cookies, prev.map(|p| p.cookies), false);
                    });
                    row.col(|ui| {
                        let now = fmt_bytes(r.storage_bytes.max(0) as u64);
                        match prev {
                            Some(p) if p.storage_bytes != r.storage_bytes => {
                                let up = r.storage_bytes > p.storage_bytes;
                                let diff = (r.storage_bytes - p.storage_bytes).unsigned_abs();
                                ui.label(format!(
                                    "{now}  {}{}",
                                    if up { "\u{2191}" } else { "\u{2193}" },
                                    fmt_bytes(diff)
                                ));
                            }
                            _ => {
                                ui.label(now);
                            }
                        }
                    });
                    row.col(|ui| {
                        delta_cell(ui, r.extensions, prev.map(|p| p.extensions), false);
                    });
                    row.col(|ui| {
                        let color = if r.high > 0 {
                            severity_color(ui, "high")
                        } else if r.medium > 0 {
                            severity_color(ui, "medium")
                        } else {
                            ui.visuals().text_color()
                        };
                        ui.label(
                            egui::RichText::new(format!(
                                "{} ({} high, {} med)",
                                r.findings, r.high, r.medium
                            ))
                            .color(color),
                        );
                    });
                    row.col(|ui| {
                        ui.label(r.info.warnings.to_string());
                    });
                    row.col(|ui| {
                        if ui
                            .small_button("\u{1F5D1}")
                            .on_hover_text(format!("Delete scan {}", r.info.id))
                            .clicked()
                        {
                            delete = Some(r.info.id);
                        }
                    });
                });
            });

        if let Some(id) = want {
            self.load_run(id);
        }
        if let Some(id) = delete {
            self.confirm_delete = Some(DeleteWhat::One(id));
        }
        if bulk {
            self.confirm_delete = Some(DeleteWhat::AllButNewest);
        }
    }

    /// Full-text search over the titles and URLs this scan kept.
    ///
    /// The index is SQLite's own FTS5, so the query is answered by the store
    /// rather than by scanning rows in memory, and it stays instant as the
    /// history grows. It searches the scan being viewed: the same pages are in
    /// every scan, and searching all of them would return each page many times.
    fn ui_search(&mut self, ui: &mut egui::Ui) {
        let Some(run_id) = self.run_id else {
            ui.label("Nothing scanned yet.");
            return;
        };

        // Re-run only when the box or the scan changed.
        if self.search_query != self.filter || self.search_run != Some(run_id) {
            self.search_query = self.filter.clone();
            self.search_run = Some(run_id);
            self.search_hits = match &self.store {
                Some(store) => {
                    views::search_urls(&store.conn, run_id, &self.filter, 500).unwrap_or_default()
                }
                None => Vec::new(),
            };
        }

        if self.data.url_count == 0 {
            ui.add_space(4.0);
            ui.label(
                "This scan kept domain totals only, so there are no pages to search. Turn on \
                 \u{201C}Keep full URLs\u{201D} in the scan options and run a scan \u{2014} or pick a scan \
                 that still has its URLs.",
            );
            return;
        }

        ui.add_space(4.0);
        if self.filter.trim().is_empty() {
            ui.label(
                egui::RichText::new(format!(
                    "Type in the search box above to look through the {} pages scan {run_id} \
                     kept. Every word has to appear, and a word matches from its start.",
                    self.data.url_count
                ))
                .weak(),
            );
            return;
        }

        let hits = self.search_hits.len();
        ui.label(
            egui::RichText::new(if hits == 500 {
                format!("First 500 matches in scan {run_id} \u{2014} narrow the words to see fewer")
            } else {
                format!("{hits} page(s) in scan {run_id} \u{2014} click a URL to copy it")
            })
            .weak()
            .small(),
        );
        ui.add_space(4.0);

        let rows = self.search_hits.clone();
        let mut copied: Option<String> = None;

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::auto().at_least(300.0))
            .column(Column::auto().at_least(160.0))
            .column(Column::auto().at_least(60.0))
            .column(Column::auto().at_least(120.0))
            .column(Column::remainder())
            .header(20.0, |mut h| {
                for label in ["Page", "Domain", "Visits", "Last visit", "URL"] {
                    h.col(|ui| {
                        ui.strong(label);
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let hit = &rows[row.index()];
                    row.col(|ui| {
                        // Rows are one line high, so text is cut to the column
                        // rather than wrapped out of its row. The whole of it
                        // is a hover away.
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                        let title = if hit.title.is_empty() {
                            "(no title)"
                        } else {
                            hit.title.as_str()
                        };
                        ui.label(title).on_hover_text(title);
                    });
                    row.col(|ui| {
                        ui.label(&hit.host);
                    });
                    row.col(|ui| {
                        ui.label(hit.visits.to_string());
                    });
                    row.col(|ui| {
                        ui.label(fmt_ts(hit.last_visit));
                    });
                    row.col(|ui| {
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                        let text = if hit.tracking_params.is_empty() {
                            egui::RichText::new(&hit.url)
                        } else {
                            egui::RichText::new(&hit.url).color(severity_color(ui, "medium"))
                        };
                        let hover = if hit.tracking_params.is_empty() {
                            format!("{}\n\nClick to copy", hit.url)
                        } else {
                            format!(
                                "{}\n\nCarries tracking parameters: {}\nClick to copy",
                                hit.url, hit.tracking_params
                            )
                        };
                        if ui.link(text).on_hover_text(hover).clicked() {
                            copied = Some(hit.url.clone());
                        }
                    });
                });
            });

        if let Some(url) = copied {
            ui.ctx().copy_text(url);
            self.status = "URL copied to the clipboard.".into();
        }
    }

    fn ui_domains(&mut self, ui: &mut egui::Ui) {
        let total = self.data.domains.len();
        let needle = self.filter.to_lowercase();
        let rows: Vec<&views::DomainRow> = self
            .data
            .domains
            .iter()
            .filter(|d| {
                (needle.is_empty()
                    || d.host.contains(&needle)
                    || d.owner.to_lowercase().contains(&needle))
                    && (!self.trackers_only || d.is_tracker())
                    && (!self.unvisited_only || d.is_third_party_only())
            })
            .collect();

        let keep_urls = self.data.url_count > 0;
        ui.horizontal_wrapped(|ui| {
            ui.toggle_value(&mut self.trackers_only, "Trackers only");
            ui.toggle_value(&mut self.unvisited_only, "Never visited");
            ui.label(
                egui::RichText::new(if rows.len() == total {
                    format!("{total} domains")
                } else {
                    format!("{} of {total} domains", rows.len())
                })
                .weak()
                .small(),
            );
            if keep_urls {
                ui.label(
                    egui::RichText::new("· click a domain for its URLs")
                        .weak()
                        .small(),
                );
            }
        });
        ui.add_space(4.0);

        let mut want_urls: Option<String> = None;

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::auto().at_least(220.0))
            .column(Column::auto().at_least(110.0))
            .column(Column::auto().at_least(110.0))
            .column(Column::auto().at_least(70.0))
            .column(Column::auto().at_least(60.0))
            .column(Column::auto().at_least(70.0))
            .column(Column::auto().at_least(80.0))
            .column(Column::remainder())
            .header(20.0, |mut h| {
                for label in [
                    "Domain",
                    "Type",
                    "Operator",
                    "Visits",
                    "URLs",
                    "Cookies",
                    "Storage",
                    "Last visit",
                ] {
                    h.col(|ui| {
                        ui.strong(label);
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let d = rows[row.index()];
                    row.col(|ui| {
                        if keep_urls && d.urls > 0 {
                            if ui.link(&d.host).clicked() {
                                want_urls = Some(d.host.clone());
                            }
                        } else {
                            ui.label(&d.host);
                        }
                    });
                    row.col(|ui| {
                        let text = pretty_class(&d.classification);
                        if d.is_tracker() {
                            ui.label(egui::RichText::new(text).color(severity_color(ui, "medium")));
                        } else {
                            ui.label(text);
                        }
                    });
                    row.col(|ui| {
                        ui.label(&d.owner);
                    });
                    row.col(|ui| {
                        ui.label(d.visits.to_string());
                    });
                    row.col(|ui| {
                        ui.label(d.urls.to_string());
                    });
                    row.col(|ui| {
                        ui.label(d.cookies.to_string());
                    });
                    row.col(|ui| {
                        ui.label(if d.storage_bytes > 0 {
                            fmt_bytes(d.storage_bytes as u64)
                        } else {
                            "—".into()
                        });
                    });
                    row.col(|ui| {
                        ui.label(fmt_ts(d.last_visit));
                    });
                });
            });

        if let Some(host) = want_urls {
            self.show_urls_for(&host);
        }

        // Drill-down panel for one domain's URLs.
        let mut close = false;
        if let Some(host) = self.detail_host.clone() {
            egui::Window::new(format!("URLs on {host}"))
                .default_size([820.0, 420.0])
                .collapsible(false)
                .show(ui.ctx(), |ui| {
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                    ui.label(
                        egui::RichText::new(format!("{} URL(s) stored", self.detail_urls.len()))
                            .weak()
                            .small(),
                    );
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for u in &self.detail_urls {
                            ui.horizontal_top(|ui| {
                                ui.label(
                                    egui::RichText::new(format!("{}×", u.visits)).weak().small(),
                                );
                                ui.vertical(|ui| {
                                    if !u.title.is_empty() {
                                        ui.label(&u.title);
                                    }
                                    ui.label(egui::RichText::new(&u.url).weak().small());
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "last visit {}",
                                            fmt_ts(u.last_visit)
                                        ))
                                        .weak()
                                        .small(),
                                    );
                                    if !u.tracking_params.is_empty() {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "tracking parameters: {}",
                                                u.tracking_params
                                            ))
                                            .color(severity_color(ui, "medium"))
                                            .small(),
                                        );
                                    }
                                });
                            });
                            ui.separator();
                        }
                    });
                });
        }
        if close {
            self.detail_host = None;
            self.detail_urls.clear();
        }
    }

    fn ui_cookies(&mut self, ui: &mut egui::Ui) {
        let total = self.data.cookies.len();
        let needle = self.filter.to_lowercase();
        let rows: Vec<&views::CookieView> = self
            .data
            .cookies
            .iter()
            .filter(|c| {
                needle.is_empty()
                    || c.host.contains(&needle)
                    || c.name.to_lowercase().contains(&needle)
            })
            .collect();

        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(if rows.len() == total {
                    format!("{total} cookies")
                } else {
                    format!("{} of {total} cookies", rows.len())
                })
                .weak()
                .small(),
            );
            ui.label(
                egui::RichText::new("· names and flags only; values are never read")
                    .weak()
                    .small(),
            );
        });
        ui.add_space(4.0);

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::auto().at_least(200.0))
            .column(Column::auto().at_least(180.0))
            .column(Column::auto().at_least(90.0))
            .column(Column::auto().at_least(70.0))
            .column(Column::auto().at_least(130.0))
            .column(Column::auto().at_least(90.0))
            .column(Column::remainder())
            .header(20.0, |mut h| {
                for label in [
                    "Domain",
                    "Name",
                    "SameSite",
                    "Flags",
                    "Expires",
                    "Partitioned",
                    "Profile",
                ] {
                    h.col(|ui| {
                        ui.strong(label);
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let c = rows[row.index()];
                    row.col(|ui| {
                        ui.label(&c.host);
                    });
                    row.col(|ui| {
                        ui.label(&c.name);
                    });
                    row.col(|ui| {
                        if c.samesite == "None" {
                            ui.label(
                                egui::RichText::new("None").color(severity_color(ui, "medium")),
                            );
                        } else {
                            ui.label(&c.samesite);
                        }
                    });
                    row.col(|ui| {
                        let mut flags = Vec::new();
                        if c.secure {
                            flags.push("Secure");
                        }
                        if c.httponly {
                            flags.push("HttpOnly");
                        }
                        ui.label(flags.join(" "));
                    });
                    row.col(|ui| {
                        ui.label(if c.persistent {
                            fmt_ts(c.expires_at)
                        } else {
                            "session".into()
                        });
                    });
                    row.col(|ui| {
                        ui.label(if c.partitioned { "yes" } else { "no" });
                    });
                    row.col(|ui| {
                        ui.label(&c.profile);
                    });
                });
            });
    }

    fn ui_storage(&mut self, ui: &mut egui::Ui) {
        ui.label(
            egui::RichText::new(
                "Local Storage, IndexedDB, service workers and caches. These survive clearing \
                 cookies. A dash means the store does not report a per-origin size.",
            )
            .weak()
            .small(),
        );
        ui.add_space(4.0);

        let rows = &self.data.storage;
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::auto().at_least(300.0))
            .column(Column::auto().at_least(130.0))
            .column(Column::auto().at_least(90.0))
            .column(Column::auto().at_least(150.0))
            .column(Column::remainder())
            .header(20.0, |mut h| {
                for label in ["Origin", "Kind", "Size", "Operator", "Profile"] {
                    h.col(|ui| {
                        ui.strong(label);
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let s = &rows[row.index()];
                    row.col(|ui| {
                        ui.label(&s.origin);
                    });
                    row.col(|ui| {
                        ui.label(s.kind.replace('_', " "));
                    });
                    row.col(|ui| {
                        ui.label(if s.size_bytes > 0 {
                            fmt_bytes(s.size_bytes as u64)
                        } else {
                            "—".into()
                        });
                    });
                    row.col(|ui| {
                        ui.label(&s.owner);
                    });
                    row.col(|ui| {
                        ui.label(&s.profile);
                    });
                });
            });
    }

    fn ui_extensions(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            if self.data.extensions.is_empty() {
                ui.label("No extensions found.");
                return;
            }
            for e in &self.data.extensions {
                ui.horizontal_top(|ui| {
                    let color = if e.risk >= 60 {
                        severity_color(ui, "high")
                    } else if e.risk >= 40 {
                        severity_color(ui, "medium")
                    } else {
                        ui.visuals().weak_text_color()
                    };
                    ui.label(
                        egui::RichText::new(format!("{:>3}", e.risk))
                            .color(color)
                            .strong(),
                    );
                    ui.vertical(|ui| {
                        let state = match e.enabled {
                            Some(false) => "  (disabled)",
                            _ => "",
                        };
                        ui.label(
                            egui::RichText::new(format!("{} {}{}", e.name, e.version, state))
                                .strong(),
                        );
                        ui.label(egui::RichText::new(&e.profile).weak().small());
                        if !e.notes.is_empty() {
                            ui.label(egui::RichText::new(&e.notes).weak());
                        }
                        if !e.host_permissions.is_empty() {
                            ui.label(
                                egui::RichText::new(format!("hosts: {}", e.host_permissions))
                                    .weak()
                                    .small(),
                            );
                        }
                        if !e.permissions.is_empty() {
                            ui.label(
                                egui::RichText::new(format!("permissions: {}", e.permissions))
                                    .weak()
                                    .small(),
                            );
                        }
                    });
                });
                ui.add_space(8.0);
                ui.separator();
            }
        });
    }

    fn ui_registry(&mut self, ui: &mut egui::Ui) {
        ui.label(
            egui::RichText::new(
                "Read while scanning. “attention” means the value leaves some collection \
                 switched on; the ones under HKCU have a button on the Findings view.",
            )
            .weak()
            .small(),
        );
        ui.add_space(4.0);

        ui.checkbox(
            &mut self.registry_attention,
            "Only settings marked for attention",
        );
        let query = self.filter.trim().to_lowercase();
        let rows: Vec<_> = self
            .data
            .registry
            .iter()
            .filter(|r| {
                (!self.registry_attention || r.verdict == "attention")
                    && (query.is_empty()
                        || [
                            &r.value_name,
                            &r.meaning,
                            &r.key_path,
                            &r.area,
                            &r.value_data,
                        ]
                        .iter()
                        .any(|v| v.to_lowercase().contains(&query)))
            })
            .collect();
        if rows.is_empty() {
            ui.label("No registry settings to display for this scan and filter.");
            return;
        }
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::auto().at_least(80.0))
            .column(Column::auto().at_least(220.0))
            .column(Column::auto().at_least(110.0))
            .column(Column::auto().at_least(260.0))
            .column(Column::remainder())
            .header(20.0, |mut h| {
                for label in ["Verdict", "Setting", "Value", "Meaning", "Key"] {
                    h.col(|ui| {
                        ui.strong(label);
                    });
                }
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let r = &rows[row.index()];
                    row.col(|ui| {
                        let color = match r.verdict.as_str() {
                            "attention" => severity_color(ui, "medium"),
                            "ok" => severity_color(ui, "ok"),
                            _ => ui.visuals().weak_text_color(),
                        };
                        ui.label(egui::RichText::new(&r.verdict).color(color));
                    });
                    row.col(|ui| {
                        ui.label(&r.value_name);
                    });
                    row.col(|ui| {
                        ui.label(&r.value_data);
                    });
                    row.col(|ui| {
                        ui.label(&r.meaning);
                    });
                    row.col(|ui| {
                        ui.label(egui::RichText::new(&r.key_path).small());
                    });
                });
            });
    }

    fn ui_profiles(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Profiles read");
            for p in &self.data.profiles {
                ui.label(egui::RichText::new(&p.key).strong());
                ui.label(
                    egui::RichText::new(format!(
                        "{}{} · {} visits · {} cookies",
                        if p.display_name.is_empty() {
                            String::new()
                        } else {
                            format!("{} · ", p.display_name)
                        },
                        p.path,
                        p.visits,
                        p.cookies
                    ))
                    .weak()
                    .small(),
                );
                ui.add_space(6.0);
            }

            if !self.data.warnings.is_empty() {
                ui.add_space(10.0);
                ui.heading("What could not be read");
                for w in &self.data.warnings {
                    ui.label(format!("{} — {}", w.profile, w.source));
                    ui.label(egui::RichText::new(&w.message).weak().small());
                    ui.add_space(4.0);
                }
            }

            ui.add_space(14.0);
            ui.heading("About this database");
            ui.label(
                egui::RichText::new(format!("{}", self.db_path.display()))
                    .weak()
                    .small(),
            );
            ui.label(
                egui::RichText::new(format!(
                    "{} full URLs stored. “Purge stored URLs” removes them and keeps the \
                     per-domain totals and findings.",
                    self.data.url_count
                ))
                .weak()
                .small(),
            );
        });
    }
}

/// One figure and its caption, in a box of its own. The text is set to extend
/// rather than wrap, so a number is never broken across lines.
impl App {
    /// Delete one scan, or every scan but the newest.
    fn delete_scans(&mut self, ids: &[i64]) {
        let Some(store) = &mut self.store else { return };
        let was_open = self.run_id;
        match store.delete_runs(ids) {
            Ok(()) => {
                self.status = match ids.len() {
                    1 => format!("Scan {} and everything it recorded are gone.", ids[0]),
                    n => format!("{n} scans and everything they recorded are gone."),
                };
                self.reload_runs();
                if was_open.map(|id| ids.contains(&id)).unwrap_or(false) {
                    match self.runs.first().map(|r| r.info.id) {
                        Some(next) => self.load_run(next),
                        None => {
                            self.run_id = None;
                            self.data = Data::default();
                            self.search_hits.clear();
                            self.status =
                                "No scans left. Press the scan button to take one.".into();
                        }
                    }
                }
            }
            Err(e) => self.status = format!("Nothing was deleted: {e:#}"),
        }
    }

    /// Deleting a scan throws away evidence, so it asks first and says what
    /// goes with it.
    fn ui_delete_dialog(&mut self, ctx: &egui::Context) {
        let Some(what) = self.confirm_delete else {
            return;
        };
        let newest = self.runs.first().map(|r| r.info.id);
        let ids: Vec<i64> = match what {
            DeleteWhat::One(id) => vec![id],
            DeleteWhat::AllButNewest => self
                .runs
                .iter()
                .map(|r| r.info.id)
                .filter(|id| Some(*id) != newest)
                .collect(),
        };
        let totals: Vec<views::RunTotals> = self
            .runs
            .iter()
            .filter(|r| ids.contains(&r.info.id))
            .cloned()
            .collect();
        let mut close = false;
        let mut go = false;

        egui::Window::new("Delete scans")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(520.0);
                match (what, totals.first()) {
                    (DeleteWhat::One(_), Some(r)) => {
                        ui.label(
                            egui::RichText::new(format!(
                                "Scan {} \u{2014} {}",
                                r.info.id,
                                fmt_ts(r.info.started_at)
                            ))
                            .strong()
                            .size(15.0),
                        );
                        ui.add_space(8.0);
                        ui.label(format!(
                            "Its {} domains, {} cookies, {} of site storage and {} findings \
                             go with it, and so do the page titles and URLs it kept.",
                            r.domains,
                            r.cookies,
                            fmt_bytes(r.storage_bytes.max(0) as u64),
                            r.findings
                        ));
                    }
                    (DeleteWhat::AllButNewest, _) => {
                        ui.label(
                            egui::RichText::new(format!("{} older scans", ids.len()))
                                .strong()
                                .size(15.0),
                        );
                        ui.add_space(8.0);
                        ui.label(match newest {
                            Some(id) => format!(
                                "Everything except scan {id}, the newest one, which stays. \
                                 Comparing scans needs more than one, so you lose the history \
                                 of what changed."
                            ),
                            None => "There is nothing to delete.".into(),
                        });
                    }
                    _ => {
                        ui.label("That scan is no longer here.");
                    }
                }
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(
                        "Nothing on this machine changes \u{2014} this only throws away what \
                         the scans recorded. Changes the tool has made are kept, and stay \
                         listed under Fixed. It cannot be undone.",
                    )
                    .weak()
                    .small(),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !ids.is_empty(),
                            egui::Button::new(
                                egui::RichText::new(match ids.len() {
                                    1 => "Delete it".to_string(),
                                    n => format!("Delete {n} scans"),
                                })
                                .color(severity_color(ui, "high")),
                            ),
                        )
                        .clicked()
                    {
                        go = true;
                        close = true;
                    }
                    if ui.button("Keep them").clicked() {
                        close = true;
                    }
                });
            });

        if close {
            self.confirm_delete = None;
        }
        if go {
            self.delete_scans(&ids);
        }
    }

    /// What the last change did. A status line is too easy to miss for
    /// something that altered the machine.
    fn ui_done_dialog(&mut self, ctx: &egui::Context) {
        let Some(done) = &self.done else { return };
        let title = done.title.clone();
        let summary = done.summary.clone();
        let details = done.details.clone();
        let undo_id = done.undo_id;
        let mut close = false;
        let mut show_list = false;
        let mut undo: Option<i64> = None;

        egui::Window::new(&title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(560.0);
                ui.label(egui::RichText::new(&summary).strong().size(15.0));
                if !details.is_empty() {
                    ui.add_space(8.0);
                    for line in &details {
                        ui.label(line);
                    }
                }
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(if undo_id.is_some() {
                        "A copy of what was removed is in the backups folder beside the \
                         database. The figures on screen are from the scan, so they still \
                         show what it saw \u{2014} scan again to see the difference."
                    } else {
                        "The figures on screen are from the scan, so they still show what it \
                         saw \u{2014} scan again to see the difference."
                    })
                    .weak()
                    .small(),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                    if let Some(id) = undo_id {
                        if ui
                            .button("Put it back")
                            .on_hover_text("Restore what this change removed")
                            .clicked()
                        {
                            undo = Some(id);
                            close = true;
                        }
                    }
                    if ui.button("See it under Fixed").clicked() {
                        show_list = true;
                        close = true;
                    }
                });
            });

        if close {
            self.done = None;
        }
        if show_list {
            self.tab = Tab::Fixed;
        }
        if let Some(id) = undo {
            self.tab = Tab::Fixed;
            self.undo_fix(id);
        }
    }

    /// A finding in full: what was found, what someone can do with it, and what
    /// to do about it. Reached by clicking the finding anywhere it is listed.
    fn ui_explain_dialog(&mut self, ctx: &egui::Context) {
        let Some(f) = &self.explaining else { return };
        let f = f.clone();
        let mut close = false;
        let mut wanted: Option<crate::fix::Fix> = None;

        egui::Window::new("What this means")
            .collapsible(false)
            .resizable(true)
            .default_width(600.0)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(640.0);
                let color = severity_color(ui, &f.severity);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(f.severity.to_uppercase())
                            .color(color)
                            .strong()
                            .small(),
                    );
                    ui.label(egui::RichText::new(&f.category).weak().small());
                });
                ui.label(egui::RichText::new(&f.title).strong().size(16.0));
                ui.add_space(10.0);

                egui::ScrollArea::vertical()
                    .max_height(420.0)
                    .show(ui, |ui| {
                        if !f.detail.is_empty() {
                            ui.label(egui::RichText::new("What was found").strong().small());
                            ui.label(&f.detail);
                            ui.add_space(10.0);
                        }
                        ui.label(
                            egui::RichText::new("Why it matters")
                                .color(color)
                                .strong()
                                .small(),
                        );
                        ui.label(crate::analysis::risk_note(&f.category));
                        if !f.action.is_empty() {
                            ui.add_space(10.0);
                            ui.label(egui::RichText::new("What to do").strong().small());
                            ui.label(&f.action);
                        }
                    });

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui.button("Close").clicked() {
                        close = true;
                    }
                    if f.handled {
                        ui.label(
                            egui::RichText::new(
                                "\u{2714} Already done \u{2014} it is listed under Fixed.",
                            )
                            .color(severity_color(ui, "ok")),
                        );
                    } else if let Some(fix) = crate::fix::Fix::parse(&f.fix) {
                        if ui
                            .button(fix.button_label())
                            .on_hover_text("Shows what would change and asks before doing it")
                            .clicked()
                        {
                            wanted = Some(fix);
                            close = true;
                        }
                    } else {
                        ui.label(
                            egui::RichText::new(
                                "No button for this one: it is a setting to change, or it \
                                 covers several sites at once. Saved passwords, cards and \
                                 extensions are never touched.",
                            )
                            .weak()
                            .small(),
                        );
                    }
                });
            });

        if close {
            self.explaining = None;
        }
        if let Some(fix) = wanted {
            self.ask_to_fix(fix);
        }
    }

    /// Everything this tool has changed, apart from what any scan found. Kept
    /// separate so a finding that has been dealt with is not read twice.
    fn ui_fixed(&mut self, ui: &mut egui::Ui) {
        let applied = self.applied.clone();
        let mut undo: Option<i64> = None;

        ui.add_space(4.0);
        if applied.is_empty() {
            ui.label("This tool has not changed anything on this machine.");
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "Findings carry a button where the change is one the tool can make \
                     safely. Whatever it removes is copied first, and what it did appears \
                     here with a way back.",
                )
                .weak()
                .small(),
            );
            return;
        }

        let live = applied.iter().filter(|f| f.undone_at.is_none()).count();
        ui.label(
            egui::RichText::new(format!(
                "{live} change(s) in place, newest first. Whatever was removed was copied \
                 into the backups folder beside the database first.",
            ))
            .weak()
            .small(),
        );
        ui.add_space(8.0);

        egui::ScrollArea::vertical().show(ui, |ui| {
            let text_width = (ui.available_width() - 120.0).max(260.0);
            for f in &applied {
                let undone = f.undone_at.is_some();
                ui.horizontal_top(|ui| {
                    ui.label(
                        egui::RichText::new(if undone { "\u{21BA}" } else { "\u{2714}" })
                            .color(severity_color(ui, if undone { "medium" } else { "ok" }))
                            .strong(),
                    );
                    ui.vertical(|ui| {
                        ui.set_max_width(text_width);
                        ui.label(
                            egui::RichText::new(format!(
                                "{} \u{00B7} {}",
                                fmt_ts(f.applied_at),
                                f.kind.replace('_', " ")
                            ))
                            .weak()
                            .small(),
                        );
                        ui.label(egui::RichText::new(&f.summary).strong());
                        for line in f.details.lines() {
                            ui.label(egui::RichText::new(line).weak().small());
                        }
                        ui.add_space(4.0);
                        if undone {
                            ui.label(
                                egui::RichText::new(format!("Put back {}", fmt_ts(f.undone_at)))
                                    .color(severity_color(ui, "ok"))
                                    .small(),
                            );
                        } else if f.undo.is_empty() {
                            ui.label(
                                egui::RichText::new("No way back from this one.")
                                    .weak()
                                    .small(),
                            );
                        } else if ui
                            .button("Put it back")
                            .on_hover_text("Restore what this change removed")
                            .clicked()
                        {
                            undo = Some(f.id);
                        }
                    });
                });
                ui.add_space(10.0);
                ui.separator();
            }
        });

        if let Some(id) = undo {
            self.undo_fix(id);
        }
    }
}

fn stat_card(ui: &mut egui::Ui, value: &str, label: &str) {
    egui::Frame::group(ui.style())
        .corner_radius(8)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(146.0);
            ui.vertical(|ui| {
                ui.add(
                    egui::Label::new(egui::RichText::new(value).size(23.0).strong())
                        .wrap_mode(egui::TextWrapMode::Extend),
                );
                ui.add(
                    egui::Label::new(egui::RichText::new(label).weak().small())
                        .wrap_mode(egui::TextWrapMode::Extend),
                );
            });
        });
}

/// One row of the navigation pane.
struct NavRow<'a> {
    icon: &'a str,
    label: &'a str,
    /// Shown right-aligned, as Explorer shows an item count.
    count: Option<i64>,
    selected: bool,
    /// 0 for a top-level row, 1 for a child of a folder.
    depth: usize,
    /// `Some(open)` draws a twisty ahead of the icon, for a folder.
    twisty: Option<bool>,
    /// The pane is showing icons only.
    collapsed: bool,
}

/// Draw a navigation row and report what the pointer did to it.
///
/// Painted by hand on purpose: a `Button` centres its content inside whatever
/// width it is given, so full-width rows put every icon in a different place.
/// Here the twisty, the icon, the label and the count each own a column.
fn nav_row(ui: &mut egui::Ui, row: &NavRow<'_>) -> egui::Response {
    const HEIGHT: f32 = 27.0;
    const INDENT: f32 = 14.0;
    const TWISTY_W: f32 = 13.0;
    const ICON_W: f32 = 22.0;

    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, HEIGHT), egui::Sense::click());
    if !ui.is_rect_visible(rect) {
        return response;
    }

    let visuals = ui.visuals();
    if row.selected {
        ui.painter().rect_filled(
            rect.shrink2(egui::vec2(2.0, 1.0)),
            4.0,
            visuals.selection.bg_fill,
        );
    } else if response.hovered() {
        ui.painter().rect_filled(
            rect.shrink2(egui::vec2(2.0, 1.0)),
            4.0,
            visuals.widgets.hovered.weak_bg_fill,
        );
    }

    let text_color = if row.selected {
        visuals.strong_text_color()
    } else {
        visuals.text_color()
    };
    let painter = ui.painter().with_clip_rect(rect);
    let mid = rect.center().y;
    let left = rect.left() + 6.0 + row.depth as f32 * INDENT;

    if row.collapsed {
        // Icons only: one centred column, nothing else fits.
        painter.text(
            egui::pos2(rect.center().x, mid),
            egui::Align2::CENTER_CENTER,
            row.icon,
            egui::FontId::proportional(16.0),
            text_color,
        );
        return response;
    }

    let mut x = left;
    if let Some(open) = row.twisty {
        painter.text(
            egui::pos2(x, mid),
            egui::Align2::LEFT_CENTER,
            if open { "\u{25BE}" } else { "\u{25B8}" },
            egui::FontId::proportional(11.0),
            visuals.weak_text_color(),
        );
    }
    x += TWISTY_W;

    painter.text(
        egui::pos2(x, mid),
        egui::Align2::LEFT_CENTER,
        row.icon,
        egui::FontId::proportional(15.0),
        text_color,
    );
    x += ICON_W;

    painter.text(
        egui::pos2(x, mid),
        egui::Align2::LEFT_CENTER,
        row.label,
        egui::FontId::proportional(14.0),
        text_color,
    );

    if let Some(n) = row.count {
        painter.text(
            egui::pos2(rect.right() - 9.0, mid),
            egui::Align2::RIGHT_CENTER,
            n.to_string(),
            egui::FontId::proportional(12.0),
            visuals.weak_text_color(),
        );
    }

    response
}

/// A short timestamp for the narrow navigation pane: day, month, time.
fn fmt_ts_short(ms: Option<i64>) -> String {
    match ms.and_then(chrono::DateTime::from_timestamp_millis) {
        None => "-".to_string(),
        Some(dt) => chrono::DateTime::<chrono::Local>::from(dt)
            .format("%d %b %H:%M")
            .to_string(),
    }
}

/// A count with its change since the previous scan. Growth is the thing worth
/// noticing here, so an increase is coloured and a fall is left plain.
fn delta_cell(ui: &mut egui::Ui, value: i64, previous: Option<i64>, less_is_worse: bool) {
    let Some(prev) = previous else {
        ui.label(value.to_string());
        return;
    };
    let diff = value - prev;
    if diff == 0 {
        ui.label(format!("{value}   ="));
        return;
    }
    let worse = if less_is_worse { diff < 0 } else { diff > 0 };
    let arrow = if diff > 0 { "\u{2191}" } else { "\u{2193}" };
    let text = egui::RichText::new(format!("{value}   {arrow}{}", diff.abs()));
    ui.label(if worse {
        text.color(severity_color(ui, "medium"))
    } else {
        text.color(severity_color(ui, "ok"))
    });
}

fn pretty_class(c: &str) -> String {
    match c {
        "first_party" => "visited site",
        "adtech_exchange" => "ad exchange",
        "tag_manager" => "tag manager",
        "session_replay" => "session recording",
        "fingerprinting" => "identity resolution",
        "" => "-",
        other => other,
    }
    .to_string()
}

fn severity_color(ui: &egui::Ui, severity: &str) -> egui::Color32 {
    let dark = ui.visuals().dark_mode;
    match severity {
        "high" => {
            if dark {
                egui::Color32::from_rgb(242, 129, 122)
            } else {
                egui::Color32::from_rgb(179, 38, 30)
            }
        }
        "medium" => {
            if dark {
                egui::Color32::from_rgb(224, 164, 88)
            } else {
                egui::Color32::from_rgb(154, 91, 0)
            }
        }
        "low" => {
            if dark {
                egui::Color32::from_rgb(143, 166, 245)
            } else {
                egui::Color32::from_rgb(59, 91, 219)
            }
        }
        "ok" => {
            if dark {
                egui::Color32::from_rgb(110, 197, 138)
            } else {
                egui::Color32::from_rgb(31, 122, 61)
            }
        }
        _ => ui.visuals().weak_text_color(),
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn review_filters_respect_search_priority_and_completed_changes() {
        let mut item = views::FindingView {
            severity: "medium".into(),
            category: "Privacy".into(),
            title: "Saved forms".into(),
            detail: String::new(),
            subject: "Example.test".into(),
            count: 1,
            action: String::new(),
            fix: String::new(),
            handled: false,
        };
        assert!(Review::Open.matches(&item, "example"));
        assert!(!Review::Open.matches(&item, "cookie"));
        assert!(!Review::High.matches(&item, ""));
        assert!(!Review::Guided.matches(&item, ""));
        item.fix = crate::fix::Fix::Autofill.to_json();
        item.severity = "high".into();
        assert!(Review::Guided.matches(&item, "forms"));
        assert!(Review::High.matches(&item, ""));
        item.handled = true;
        for mode in [Review::Open, Review::High, Review::Guided] {
            assert!(!mode.matches(&item, ""));
        }
        assert!(Review::All.matches(&item, "privacy"));
    }

    #[test]
    fn forgetting_pages_preserves_other_scans_and_their_search_results() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(dir.path().join("audit.db"), dir.path().join("window"));
        assert!(!app.opts.keep_urls);
        let store = app.store.as_mut().unwrap();
        store
            .conn
            .execute_batch(
                "INSERT INTO domains(id,host) VALUES(1,'example.test');
            INSERT INTO urls(run_id,profile_id,domain_id,url,title) VALUES
            (1,1,1,'https://example.test/a','first'),(2,1,1,'https://example.test/b','second');
            INSERT INTO urls_fts(urls_fts) VALUES('rebuild');",
            )
            .unwrap();
        app.purge_urls(1);
        let conn = &app.store.as_ref().unwrap().conn;
        assert_eq!(views::url_count(conn, 1).unwrap(), 0);
        assert_eq!(views::search_urls(conn, 2, "second", 10).unwrap().len(), 1);
    }
}
