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

## Try it

Windows 10 or 11, and nothing else installed — it finds your browsers itself and
needs no administrator rights.

**Just want to run it?** Download `lookingglass.exe` from the
[latest release](https://github.com/mughal/lookingglass/releases/latest). It is
one file, there is nothing to install, and the release lists its SHA-256 so you
can check what you downloaded. It is not code-signed, so SmartScreen will object
the first time; the release says what to do about that. Every release is built
by GitHub Actions from the tagged commit, with a provenance attestation, so you
can verify the exe came from the source below.

**To build it yourself, you need**

- [Rust](https://rustup.rs) — edition 2024, so 1.85 or newer. Built and tested
  on 1.100.
- A C toolchain, because SQLite is compiled from source: Visual Studio **Build
  Tools** with the *Desktop development with C++* workload. Nothing else is
  needed; there is no Visual Studio project here.

**Build and run**

```powershell
git clone https://github.com/mughal/lookingglass
```

```powershell
cd lookingglass
```

```powershell
cargo run --release
```

The window opens. Choose **Scan now**. A full scan of every profile takes a
few seconds, and nothing is written to a browser or the registry by it. The
binary is `target\release\lookingglass.exe` — copy it anywhere and run it on
its own.

**The command line is the same program**

```powershell
cargo run --release -- scan --html report.html --open
```

| Command | What it does |
| --- | --- |
| `lookingglass` | Open the desktop app |
| `lookingglass profiles` | List the browser profiles that would be read — try this first |
| `lookingglass scan` | Scan, store the result, print a summary and what to do |
| `lookingglass report --open` | Write a standalone HTML report from the last scan |
| `lookingglass search <words>` | Search page titles and URLs the last scan kept |
| `lookingglass fixes` | List the changes this tool can make for you |
| `lookingglass fix <n>` | Show what fix `<n>` would change, then ask before doing it |
| `lookingglass applied` / `undo <id>` | What has been changed, and how to put it back |
| `lookingglass scans` | List every scan kept in the database |
| `lookingglass delete-scan <n>` | Throw away scan `<n>`, or `old` to keep only the newest |
| `lookingglass purge-urls` | Delete the stored full URLs, keep every total |
| `lookingglass where` | Print the database path |

Options: `--db <path>`, `--run <id>`, `--html <path>`, `--open`, `--limit <n>`,
`--no-urls`, `--no-registry`, `--no-storage`, `--quiet`, `--yes`.

**If the build cannot find a linker**

`link.exe not found`, or the linker exiting 1, means rustc cannot see your Build
Tools — usually an install that `vswhere` does not report. Copy
`.cargo/config.toml.example` to `.cargo/config.toml` and correct the paths in it
for your machine. That file is git-ignored, so your copy stays local. Installing
Build Tools through the normal installer avoids it entirely.

**To remove it again**

Delete `%LOCALAPPDATA%\LookingGlass` — the database, the window position and any
backups a fix made live there and nowhere else. Nothing is installed, no service
is registered, and no registry key is created except by a fix you confirmed.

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

## What the app shows

Choose **Scan options** to adjust coverage. Desktop scans start with full page URLs
and titles off. Enable **Keep full URLs** for page search. Link tagging is still
counted with this option off. The CLI keeps URLs unless you pass `--no-urls`.

**Forget pages** asks before deleting saved history URLs and titles for the
selected scan. It leaves other scans, browser history, registry records and
exported reports alone. This deletion has no undo.

Use **Review findings** for open items, **High priority** for the most urgent
ones, or **Guided fixes** for actions you can preview. Search within Findings
or filter Registry to settings marked for attention.

| View | |
| --- | --- |
| **Overview** | The figures at a glance, then **What to do**: the five distinct steps behind the findings that matter, each with its button where there is one |
| **Findings** | Everything found, worst first, each with what it means and what to do about it |
| **Fixed** | Every change this tool has made, with what it did and a way back. Kept apart from the findings on purpose — see *Once something is fixed* |
| **Domains** | Every domain, with its operator, visits, cookies and storage — filter to trackers, or to ones you never visited |
| **Search** | Full-text search over the page titles and URLs the scan kept |
| **Cookies**, **Site storage**, **Extensions**, **Registry**, **Profiles** | The raw evidence behind the findings |
| **Previous scans** | A folder per scan; open one to load it everywhere, or **All scans** to see what changed between them and to delete the ones you are done with |

In **Findings** and **What to do**, choose Regular, Large or Extra large text.
Expand **Why this matters** on a card to understand the risk. Preview supported
changes before confirming them. Choose **Manual steps** in Findings to see
the affected profiles. Each has its own numbered guide with the browser name,
profile folder and steps to confirm you opened the right profile. You can search
for a profile by name. Windows settings and browser policies have separate
instructions. Older scans may require a rescan to identify profiles. Settings names
can vary by browser and version.

Click any Overview total to inspect the matching records. For example,
**Cross-site cookies** opens Cookies with its cross-site filter selected.
Selecting a sensitive store opens its finding, which may cover several profiles.

Use the shortcut beside an affected profile to request its browser settings.
Looking Glass checks the current profile list first. For Chromium browsers,
**Open + copy address** also replaces the clipboard with the internal settings
address. If only a window opens, check the profile, then press Ctrl+L, Ctrl+V
and Enter. **Copy address** also works for custom installations and Tor Browser.
Windows settings and policy shortcuts apply outside individual profiles.
Opening a browser can resume sync or restore tabs. Close it before using a fix
that needs its files.

The window remembers where you left it, and will not reopen off-screen if the
monitor it was on is gone.

## Findings

Heuristics over local evidence, most serious first:

- **domains nothing can account for** holding site storage: not in the tracker
  list, and with no history entry anywhere
- tracker domains holding persistent site storage
- domains with cookies here that you never visited
- cookies that last over a year, and cross-site (`SameSite=None`) cookies
- extensions whose declared permissions give them broad reach
- history in sensitive categories (guessed from domain names — verify before acting)
- password, card and autofill stores, by item count
- Windows and browser policy switches that leave collection on
- typed URLs kept in the registry, which clearing browser history does not remove
- tracking parameters (`gclid`, `fbclid`, `utm_*`) in visited URLs

**A name you know ranks below one you do not.** Google, Facebook and GitHub
holding storage is a trade you can judge: you can look up who they are, read
what they say they do, and you are signed in to them on purpose. A host that is
in no tracker list and in no history entry offers none of that — something
embedded in a page left an identifier and nothing says whose. So those come
first, and a per-site finding for a company with a name is marked medium rather
than high. Clearing one of the unaccounted ones costs you nothing: there is no
account there to be signed out of.

Every finding carries a **What to do** line: where the setting lives in Chrome,
Firefox or Windows Settings, and what changing it actually does, and a **Why it
matters** explanation of what someone can do with what was found. The app, the
HTML report and `lookingglass scan` each lead with the five or six distinct
steps behind the findings that matter, one step per piece of advice. Where the
tool can carry a step out itself, the same finding has a button — see *Fixing
what it finds* below.

The tracker list in `data/trackers.tsv` is editable: `host`, `owner`, `category`,
tab-separated.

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
  the app lists them under **Fixed**, each with its own "Put it back".
- **Some things are never touched.** Saved passwords, cards and addresses are
  not deleted — a lost credential cannot be recovered from here. Extensions are
  not removed or disabled, because Chromium signs its own preferences and
  editing them makes it report corrupted settings and reset them. Service
  workers and cached responses are left to the browser's own "Delete site
  data". Those findings keep their advice and have no button.

### Once something is fixed

The window says what it did. A change closes with what was altered, how many
rows or keys it touched, where the copy of what it removed went, and a **Put it
back** where there is one — not a line in the status bar you might miss. If it
could not be done, it says that instead, and nothing was touched.

After that the job has to stop asking to be done. The figures on screen still
belong to the scan, which was taken before the change, so the finding is still
in the list — but it no longer appears in **What to do**, it is marked *Done
since this scan* where it is listed, and it is listed again under **Fixed**
with its own way back. A fix counts for a scan only if it happened after that
scan was taken and has not been undone, so loading an older scan tells you what
that scan saw, and the next scan simply does not report it.

## Deleting scans

Every scan is kept until you say otherwise, and they add up: each one stores
every domain, cookie, storage origin and page title it saw. The **All scans**
view has a delete button on each row and a **Delete all but the newest** beside
the heading; right-clicking a scan in the navigation pane offers the same.
Either way it says what goes with it and asks first.

```powershell
lookingglass scans
```

```powershell
lookingglass delete-scan 3
```

`delete-scan old` keeps the newest scan and throws away the rest. Nothing on
the machine changes: this only forgets what a scan recorded. Changes the tool
made are *not* deleted with it — they describe the machine, not the scan, and
stay under **Fixed** with their backups. Domains no remaining scan mentions are
dropped, the search index is rebuilt and the file is vacuumed, so the database
actually shrinks.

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

Every scan is kept until you delete it. The navigation pane lists the recent
ones, and **All scans** shows the whole history with the change from the scan before it — domains,
cookies, storage, extensions and findings, so you can see what blocking
third-party cookies or removing an extension actually did. Clicking a scan loads
it into every view.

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

## Storage model

One SQLite database, by default
`%LOCALAPPDATA%\LookingGlass\audit.db`. Every scan is a numbered run, so you can
compare over time.

Reporting works at domain level. Full URLs live in one table of their own
(`urls`), which `purge-urls` empties without touching any aggregate or finding —
the audit database never has to stay as sensitive as the history it read.

Run `--no-urls` to never store full URLs in the first place.

Everything the tool owns sits in one folder:

| Path | |
| --- | --- |
| `%LOCALAPPDATA%\LookingGlass\audit.db` | Every scan, and the log of changes made |
| `%LOCALAPPDATA%\LookingGlass\window.json` | Where the window was last left |
| `%LOCALAPPDATA%\LookingGlass\backups\` | What a fix removed, kept so it can be undone |
| `%TEMP%\lookingglass-run-<n>.html` | Reports, when you do not name a path |

## How browser files are read safely

Browsers hold their SQLite files open. Each database is copied — with its `-wal`
and `-shm` sidecars — into a temporary directory, then opened **read-only**. The
original is only ever read. The same applies to LevelDB stores, where the `LOCK`
file is left behind so the running browser is undisturbed.

You do not need to close your browsers to scan. If a file is mid-write and
cannot be copied, that source is skipped and listed under "what could not be
read". A fix is the other way round: it writes the profile's real files, so it
checks first that no one else has them open and stops if the browser is up.

## Layout

```
src/
  main.rs          CLI and entry point
  gui.rs           egui desktop app
  fix.rs           the only code that writes: previews, changes, backups, undo
  db.rs            schema, migrations, writers, purge
  views.rs         read queries shared by the app, the report and the CLI
  analysis.rs      classification, findings, advice, extension scoring
  report.rs        standalone HTML export
  profiles.rs      browser and profile discovery
  window_state.rs  remembers the window, and refuses to restore it off-screen
  scan/            history, cookies, storage, extensions, sensitive, registry
  model.rs util.rs
data/trackers.tsv  the tracker list, editable
.github/workflows/release.yml  builds and publishes a tagged release
```

Everything that writes is in `fix.rs`; nothing under `scan/` has a write path.
`cargo test` covers the parts worth being sure about: tracker and sensitive-site
classification, extension scoring, LevelDB origin parsing, search queries built
from typed text, and each way a fix changes something — cookies deleted by host
with subdomains left alone, one origin's Local Storage keys going while another
origin's stay, an IndexedDB directory moved to the backup and brought back, and
a registry value written and put back. It also covers the two pieces of
bookkeeping that are easy to get subtly wrong: deleting a scan takes that
scan's rows and the hosts only it saw while leaving the other scan and the
record of changes made intact, and a finding counts as handled only when its
own fix was carried out after the scan and not undone.

## Limits worth knowing

- Per-origin sizes are exact for IndexedDB and Firefox storage; Chromium service
  workers and Session Storage report presence without a size (shown as `—`).
- Sensitive-category labels come from the domain name alone and will produce
  false positives.
- The tracker list is a curated starting set, not an exhaustive blocklist.
- Windows only, and it reads the profiles of the user running it.
- A tool, not a product: no installer, no updater, no telemetry, no licence
  chosen yet. Read `fix.rs` before letting it change anything on a machine you
  care about — that is the whole point of it being this small.
