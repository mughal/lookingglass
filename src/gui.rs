//! The desktop app: an icon toolbar across the top, an Explorer-style
//! navigation pane down the left, and the selected view filling the rest.
//!
//! Scanning runs on a worker thread with its own database connection, so the
//! window stays responsive and progress appears as it happens.

use eframe::egui;
use egui_extras::{Column, TableBuilder};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};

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
    /// Fixes already carried out, newest first.
    applied: Vec<views::FixLogView>,
}

/// A fix the person has asked about but not yet confirmed.
struct Pending {
    fix: crate::fix::Fix,
    preview: crate::fix::Preview,
}

impl Tab {
    /// Icon, label. Icons are drawn from the fonts egui bundles, so no extra
    /// font or image assets are needed.
    fn icon(self) -> &'static str {
        match self {
            Tab::Overview => "\u{1F4CA}",   // bar chart
            Tab::Findings => "\u{26A0}",    // warning sign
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

    const ALL: [Tab; 9] = [
        Tab::Overview,
        Tab::Findings,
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
            opts: ScanOptions::default(),
            filter: String::new(),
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
            self.applied = views::applied_fixes(&store.conn, 25).unwrap_or_default();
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
                let _ = store.log_fix(Some(run_id), fix.kind(), fix.subject(), &outcome);
                self.status = format!(
                    "{} — scan again to see it in the figures.",
                    outcome.summary
                );
            }
            Err(e) => self.status = format!("Not done: {e:#}"),
        }
        self.reload_runs();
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
                self.status = format!("Undone: {msg}");
            }
            Err(e) => self.status = format!("Could not undo it: {e:#}"),
        }
        self.reload_runs();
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
                        s.run_id, s.elapsed_ms, s.profiles, s.cookie_rows, s.storage_rows, s.findings
                    );
                    self.reload_runs();
                    self.load_run(s.run_id);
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

    fn purge_urls(&mut self) {
        let Some(store) = &mut self.store else { return };
        match store.purge_urls(None) {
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

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Overview => self.ui_overview(ui),
            Tab::Findings => self.ui_findings(ui),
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
                        ui.label(
                            egui::RichText::new(line).color(severity_color(ui, "high")),
                        );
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

    /// Icon buttons for the actions, a search box, and the scan being viewed.
    /// Every icon carries a tooltip, so nothing depends on recognising a glyph.
    fn ui_toolbar(&mut self, ui: &mut egui::Ui) {
        const ICON: f32 = 19.0;
        let button = |glyph: &str| {
            egui::Button::new(egui::RichText::new(glyph).size(ICON))
                .min_size(egui::vec2(38.0, 30.0))
        };

        ui.add_space(5.0);
        ui.horizontal_wrapped(|ui| {
            let scanning = self.worker.is_some();

            if ui
                .add_enabled(!scanning, button("\u{25B6}"))
                .on_hover_text("Scan now — read every browser profile on this machine")
                .clicked()
            {
                self.start_scan();
            }

            let has_run = self.run_id.is_some();
            if ui
                .add_enabled(has_run, button("\u{1F4C4}"))
                .on_hover_text("Export this scan as a standalone HTML report, and open it")
                .clicked()
            {
                self.export_html();
            }

            if ui
                .add_enabled(self.data.url_count > 0, button("\u{1F5D1}"))
                .on_hover_text(format!(
                    "Purge the {} stored full URLs — domain totals and findings are kept",
                    self.data.url_count
                ))
                .clicked()
            {
                self.purge_urls();
            }

            ui.separator();

            ui.menu_button(egui::RichText::new("\u{2699}").size(ICON), |ui| {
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

            // One search box for every table, rather than one per view. On
            // the Search tab it is a query over the stored pages instead.
            if ui
                .add(
                    egui::Button::new(egui::RichText::new("\u{1F50D}").size(ICON - 3.0))
                        .frame(self.tab == Tab::Search),
                )
                .on_hover_text("Search page titles and URLs from this scan")
                .clicked()
            {
                self.tab = Tab::Search;
            }
            let hint = match self.tab {
                Tab::Cookies => "domain or cookie name",
                Tab::Domains => "domain or operator",
                Tab::Search => "words in a page title or URL",
                _ => "filter",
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
        let toggle = if self.nav_collapsed { "\u{00BB}" } else { "\u{00AB}" };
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
                    if nav_row(ui, &row)
                        .on_hover_text(format!(
                            "Open scan {} — {}\n{} domains, {} cookies, {} findings",
                            r.info.id,
                            fmt_ts(r.info.started_at),
                            r.domains,
                            r.cookies,
                            r.findings
                        ))
                        .clicked()
                    {
                        want = Some(r.info.id);
                    }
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
            Tab::Findings => d.findings.len(),
            Tab::Domains => d.domains.len(),
            Tab::Search => return None,
            Tab::Cookies => d.cookies.len(),
            Tab::Storage => d.storage.len(),
            Tab::Extensions => d.extensions.len(),
            Tab::Registry => d.registry.len(),
            Tab::Profiles => d.profiles.len(),
            Tab::History => self.runs.len(),
        };
        if n == 0 {
            None
        } else {
            Some(n as i64)
        }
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
        let high = d.findings.iter().filter(|f| f.severity == "high").count();
        let medium = d.findings.iter().filter(|f| f.severity == "medium").count();

        let mut wanted: Option<crate::fix::Fix> = None;
        let mut undo: Option<i64> = None;

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(4.0);
            if self.run_id.is_none() {
                ui.label(
                    "Nothing scanned yet. “Scan now” reads the browser profiles under your user \
                     folder and a few registry values. Scanning only reads, and nothing is sent \
                     anywhere. Changes happen only when you press a button that says what it \
                     will change.",
                );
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

            let cards: Vec<(String, &str)> = vec![
                (d.domains.len().to_string(), "domains seen"),
                (trackers.to_string(), "tracker domains"),
                (unvisited.to_string(), "domains never visited"),
                (d.cookies.len().to_string(), "cookies"),
                (cross_site.to_string(), "cross-site cookies"),
                (fmt_bytes(storage_total.max(0) as u64), "site storage"),
                (visits.to_string(), "page visits"),
                (d.extensions.len().to_string(), "extensions"),
                (format!("{high} / {medium}"), "high / medium findings"),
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
            // the findings that matter most, each one said once.
            let todo = views::top_actions(&d.findings, 5);
            if !todo.is_empty() {
                ui.add_space(20.0);
                ui.heading("What to do");
                ui.label(
                    egui::RichText::new(
                        "Steps for you to take in your browser or in Windows. Looking Glass \
                         changes nothing itself \u{2014} it only reads.",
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
                            ui.label(egui::RichText::new(&f.title).strong());
                            ui.label(&f.action);
                            if let Some(fix) = crate::fix::Fix::parse(&f.fix) {
                                ui.add_space(4.0);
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
                    ui.add_space(8.0);
                }
            }

            if !self.applied.is_empty() {
                ui.add_space(18.0);
                ui.heading("Changes made");
                ui.label(
                    egui::RichText::new(
                        "What this tool changed, newest first. Whatever it removed was \
                         copied to the backups folder beside the database first.",
                    )
                    .weak()
                    .small(),
                );
                ui.add_space(4.0);
                for f in &self.applied {
                    ui.horizontal_top(|ui| {
                        ui.label(
                            egui::RichText::new(fmt_ts(f.applied_at))
                                .weak()
                                .small(),
                        );
                        ui.vertical(|ui| {
                            ui.label(&f.summary);
                            if !f.details.is_empty() {
                                ui.label(egui::RichText::new(&f.details).weak().small());
                            }
                            if f.undone_at.is_some() {
                                ui.label(
                                    egui::RichText::new("Undone")
                                        .color(severity_color(ui, "ok"))
                                        .small(),
                                );
                            } else if !f.undo.is_empty() && ui.button("Undo").clicked() {
                                undo = Some(f.id);
                            }
                        });
                    });
                    ui.add_space(6.0);
                }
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
        if let Some(id) = undo {
            self.undo_fix(id);
        }
    }

    fn ui_findings(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            if self.data.findings.is_empty() {
                ui.label("No findings for this scan.");
                return;
            }
            // Inside a horizontal layout a column has no width of its own, so
            // the text would run off the edge instead of wrapping. Measure
            // first, and hand the column what is left after the badge.
            let text_width = (ui.available_width() - 86.0).max(260.0);

            let mut wanted: Option<crate::fix::Fix> = None;

            for f in &self.data.findings {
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
                        ui.label(egui::RichText::new(&f.title).strong());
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
                        if let Some(fix) = crate::fix::Fix::parse(&f.fix) {
                            ui.add_space(5.0);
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
                ui.add_space(10.0);
                ui.separator();
            }

            if let Some(fix) = wanted {
                self.ask_to_fix(fix);
            }
        });
    }

    /// Every scan, newest first, with the change from the scan before it.
    /// Clicking a row loads that scan into every other view.
    fn ui_history(&mut self, ui: &mut egui::Ui) {
        if self.runs.is_empty() {
            ui.label("No scans yet.");
            return;
        }

        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(
                "Click a scan to load it. The arrows compare each scan with the one before it, \
                 so you can see what a change of settings did.",
            )
            .weak()
            .small(),
        );
        ui.add_space(6.0);

        let current = self.run_id;
        let runs = self.runs.clone();
        let mut want: Option<i64> = None;

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::auto().at_least(56.0))
            .column(Column::auto().at_least(140.0))
            .column(Column::auto().at_least(64.0))
            .column(Column::auto().at_least(104.0))
            .column(Column::auto().at_least(104.0))
            .column(Column::auto().at_least(128.0))
            .column(Column::auto().at_least(84.0))
            .column(Column::auto().at_least(152.0))
            .column(Column::remainder())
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
                });
            });

        if let Some(id) = want {
            self.load_run(id);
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
                Some(store) => views::search_urls(&store.conn, run_id, &self.filter, 500)
                    .unwrap_or_default(),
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
                    "Domain", "Type", "Operator", "Visits", "URLs", "Cookies", "Storage", "Last visit",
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
                            ui.label(
                                egui::RichText::new(text).color(severity_color(ui, "medium")),
                            );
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
                    "Domain", "Name", "SameSite", "Flags", "Expires", "Partitioned", "Profile",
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

        let rows = &self.data.registry;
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
        ui.painter()
            .rect_filled(rect.shrink2(egui::vec2(2.0, 1.0)), 4.0, visuals.selection.bg_fill);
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
