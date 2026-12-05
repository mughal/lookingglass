# Looking Glass

A local audit of what your browsers keep about you on this Windows
machine. It reads your own browser profiles, builds a picture of who is tracking
you and what data survives a "clear cookies", and reports.

**Nothing leaves this machine.** There is no network code in it at all.

**Looking is separate from acting.** Scanning and reporting only read: no
browser file, cookie or registry value is written, and the tool can run start
to finish without changing anything. Changing something takes a deliberate
second step — a button beside a finding, or `lookingglass fix` — which says
what it will do, keeps a copy of whatever it removes, and refuses to touch a
browser's files while that browser is running. See *Fixing what it finds*.

**Some things are only ever counted.** Cookie values and saved credentials are
never read: for password, card and autofill stores the tool counts rows and
nothing else, and it never decrypts any of them.

## What it looks at

| Source | What is collected |
| --- | --- |
| History (`History`, `places.sqlite`) | URLs, titles, visit counts and times, aggregated per domain |
| Cookies (`Network/Cookies`, `cookies.sqlite`) | Host, name, path, Secure / HttpOnly / SameSite, lifetime, partition key — **never values** |
| Site storage | Local Storage, IndexedDB, service workers, cache storage: which origins, which kind, how large |
| Extensions | Name, version, enabled state, declared permissions and host access |
| Sensitive stores | *Counts only*: saved passwords, cards, addresses, autofill entries, download records, whether sync is on |
| Registry | Windows telemetry and personalization switches, Chrome/Edge/Firefox/Brave policies, `TypedURLs`, installed browsers |

Browsers found automatically: Chrome (all channels), Edge, Brave, Vivaldi,
Chromium, Opera, Firefox, Firefox Developer Edition, Tor Browser — every profile
of each.

## Why site storage matters

Most "clear my cookies" habits leave Local Storage, IndexedDB and service
workers in place, and those hold identifiers just as well as a cookie does. The
report calls out tracker-owned origins that keep state, and domains that hold
data here even though you never visited them.

## Speed

Measured on the machine it was written on: 17 profiles across Chrome, Edge,
Brave, Opera and Firefox — 5,552 history rows, 7,051 cookies, 935 storage
origins, 66 extensions — **2.8 seconds** for a full scan, release build.
Profiles are read in parallel.

## Running it

```powershell
cargo run --release
```

That opens the desktop window. Press **Scan now**.

Command line:

```powershell
cargo run --release -- scan --html report.html --open
cargo run --release -- profiles       # list what would be read
cargo run --release -- report --open  # HTML from the last scan
cargo run --release -- purge-urls     # drop stored full URLs, keep aggregates
cargo run --release -- where          # database path
```

Options: `--db <path>`, `--run <id>`, `--no-urls`, `--no-registry`,
`--no-storage`, `--quiet`.

### Build toolchain note

`.cargo/config.toml` points the linker and `cc` at the Visual Studio Build Tools
2019 install on this machine, because that install is not registered where rustc
normally looks for it. If you install Build Tools with the "Desktop development
with C++" workload through the normal installer, rustc finds it by itself and
that file can be deleted.

## Storage model

One SQLite database, by default
`%LOCALAPPDATA%\LookingGlass\audit.db`. Every scan is a numbered run, so you can
compare over time.

Reporting works at domain level. Full URLs live in one table of their own
(`urls`), which `purge-urls` empties without touching any aggregate or finding —
the audit database never has to stay as sensitive as the history it read.

Run `--no-urls` to never store full URLs in the first place.

## How browser files are read safely

Browsers hold their SQLite files open. Each database is copied — with its `-wal`
and `-shm` sidecars — into a temporary directory, then opened **read-only**. The
original is only ever read. The same applies to LevelDB stores, where the `LOCK`
file is left behind so the running browser is undisturbed.

You do not need to close your browsers to scan. If a file is mid-write and
cannot be copied, that source is skipped and listed under "what could not be
read". A fix is the other way round: it writes the profile's real files, so it
checks first that no one else has them open and stops if the browser is up.

## Fixing what it finds

Every finding that can be acted on has a button beside it, and
`lookingglass fixes` lists the same set for the command line. A fix always
shows what it would change before it changes anything:

- **Windows privacy switches** — the advertising ID, tailored experiences,
  suggested content, Bing in the Start menu, feedback frequency. Per-user
  values only; the telemetry policies live under HKLM and belong to whoever
  administers the machine.
- **Typed URLs** kept in the registry, which clearing browser history leaves
  behind.
- **One site's cookies and storage**, across every profile that has them.
- **Cookies from sites you never visited** — the ones embedded content left.
- **Remembered form entries** and the **download list** (the files themselves
  are untouched).

Three rules hold for all of them:

- **A browser's files are written only while it is closed.** The file is opened
  for exclusive access first; if the browser holds it the fix stops and says
  so, because a running browser keeps its own copy in memory and would write it
  straight back.
- **Whatever is removed is kept.** Databases are copied and whole directories
  are moved, both into `backups/` beside the audit database. `lookingglass
  applied` lists what was changed and `lookingglass undo <id>` puts it back;
  the app has an Undo beside each entry under "Changes made".
- **Some things are never touched.** Saved passwords, cards and addresses are
  not deleted — a lost credential cannot be recovered from here. Extensions are
  not removed or disabled, because Chromium signs its own preferences and
  editing them makes it report corrupted settings and reset them. Service
  workers and cached responses are left to the browser's own "Delete site
  data". Those findings keep their advice and have no button.

## Findings

Heuristics over local evidence, most serious first:

- tracker domains holding persistent site storage
- domains with cookies here that you never visited
- cookies that last over a year, and cross-site (`SameSite=None`) cookies
- extensions whose declared permissions give them broad reach
- history in sensitive categories (guessed from domain names — verify before acting)
- password, card and autofill stores, by item count
- Windows and browser policy switches that leave collection on
- typed URLs kept in the registry, which clearing browser history does not remove
- tracking parameters (`gclid`, `fbclid`, `utm_*`) in visited URLs

Every finding carries a **What to do** line: where the setting lives in Chrome,
Firefox or Windows Settings, and what changing it actually does. The app, the
HTML report and `lookingglass scan` each lead with the five or six distinct
steps behind the findings that matter, one step per piece of advice. Where the
tool can carry a step out itself, the same finding has a button — see *Fixing
what it finds* above.

The tracker list in `data/trackers.tsv` is editable: `host`, `owner`, `category`,
tab-separated.

## Searching what was kept

`lookingglass search insurance quote` looks through the page titles and URLs of
the last scan, and the **Search** view does the same in the app. It is SQLite's
own FTS5 index over the `urls` table, built as each profile is written, so the
answer comes back in milliseconds however long the history gets. Every word has
to appear and each one matches from its start, so `face` finds `facebook`.
Whatever you type is treated as words, never as query syntax.

The index holds no second copy of the text — it reads rows back from `urls` —
so `purge-urls` takes the searchable text away with the URLs, and the view says
so rather than looking empty.

## Comparing scans

Every scan is kept. The navigation pane lists the recent ones, and **All scans**
shows the whole history with the change from the scan before it — domains,
cookies, storage, extensions and findings, so you can see what blocking
third-party cookies or removing an extension actually did. Clicking a scan loads
it into every view.

## Layout

```
src/
  main.rs        CLI and entry point
  gui.rs         egui desktop app
  db.rs          schema, writers, purge
  views.rs       read queries shared by GUI and HTML report, and the advice list
  window_state.rs  remembers the window, and refuses to restore it off-screen
  report.rs      standalone HTML export
  analysis.rs    classification, findings, extension scoring
  profiles.rs    browser and profile discovery
  scan/
    history.rs cookies.rs storage.rs extensions.rs sensitive.rs registry.rs
  model.rs util.rs
data/trackers.tsv
```

## Limits worth knowing

- Per-origin sizes are exact for IndexedDB and Firefox storage; Chromium service
  workers and Session Storage report presence without a size (shown as `—`).
- Sensitive-category labels come from the domain name alone and will produce
  false positives.
- The tracker list is a curated starting set, not an exhaustive blocklist.
- Windows only, and it reads the profiles of the user running it.
