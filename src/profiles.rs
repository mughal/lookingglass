//! Finds browsers and their profile directories under the current user's profile.
//!
//! Read-only throughout: directory listings, `Local State`, and `profiles.ini`.

use crate::model::{Family, Profile};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

struct ChromiumBrowser {
    name: &'static str,
    /// Path relative to the base directory given by `base`.
    rel: &'static str,
    base: Base,
}

#[derive(Clone, Copy)]
enum Base {
    LocalAppData,
    RoamingAppData,
}

/// Chromium-family browsers we know where to look for.
const CHROMIUM: &[ChromiumBrowser] = &[
    ChromiumBrowser { name: "Chrome", rel: r"Google\Chrome\User Data", base: Base::LocalAppData },
    ChromiumBrowser { name: "Chrome Beta", rel: r"Google\Chrome Beta\User Data", base: Base::LocalAppData },
    ChromiumBrowser { name: "Chrome Dev", rel: r"Google\Chrome Dev\User Data", base: Base::LocalAppData },
    ChromiumBrowser { name: "Chrome Canary", rel: r"Google\Chrome SxS\User Data", base: Base::LocalAppData },
    ChromiumBrowser { name: "Edge", rel: r"Microsoft\Edge\User Data", base: Base::LocalAppData },
    ChromiumBrowser { name: "Edge Beta", rel: r"Microsoft\Edge Beta\User Data", base: Base::LocalAppData },
    ChromiumBrowser { name: "Brave", rel: r"BraveSoftware\Brave-Browser\User Data", base: Base::LocalAppData },
    ChromiumBrowser { name: "Vivaldi", rel: r"Vivaldi\User Data", base: Base::LocalAppData },
    ChromiumBrowser { name: "Chromium", rel: r"Chromium\User Data", base: Base::LocalAppData },
    ChromiumBrowser { name: "Opera", rel: r"Opera Software\Opera Stable", base: Base::RoamingAppData },
    ChromiumBrowser { name: "Opera GX", rel: r"Opera Software\Opera GX Stable", base: Base::RoamingAppData },
];

/// Profile-shaped directories we never want to report on.
const SKIP_DIRS: &[&str] = &["System Profile", "Guest Profile"];

fn base_dir(b: Base) -> Option<PathBuf> {
    let var = match b {
        Base::LocalAppData => "LOCALAPPDATA",
        Base::RoamingAppData => "APPDATA",
    };
    std::env::var_os(var).map(PathBuf::from)
}

/// Every profile of every browser we can find for this user.
pub fn discover() -> Vec<Profile> {
    let mut out = Vec::new();
    out.extend(discover_chromium());
    out.extend(discover_firefox());
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

fn discover_chromium() -> Vec<Profile> {
    let mut out = Vec::new();

    for b in CHROMIUM {
        let Some(base) = base_dir(b.base) else { continue };
        let user_data = base.join(b.rel);
        if !user_data.is_dir() {
            continue;
        }

        let names = chromium_profile_names(&user_data);

        // Opera keeps a single profile in the browser directory itself.
        if looks_like_chromium_profile(&user_data) {
            out.push(Profile {
                browser: b.name.to_string(),
                family: Family::Chromium,
                key: format!("{}/Default", b.name),
                display_name: None,
                path: user_data.clone(),
            });
        }

        let Ok(entries) = std::fs::read_dir(&user_data) else { continue };
        for entry in entries.filter_map(|e| e.ok()) {
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let dir_name = entry.file_name().to_string_lossy().to_string();
            if SKIP_DIRS.contains(&dir_name.as_str()) {
                continue;
            }
            let path = entry.path();
            if !looks_like_chromium_profile(&path) {
                continue;
            }
            out.push(Profile {
                browser: b.name.to_string(),
                family: Family::Chromium,
                key: format!("{}/{}", b.name, dir_name),
                display_name: names.get(&dir_name).cloned(),
                path,
            });
        }
    }

    out
}

/// A Chromium profile directory always carries a `Preferences` file.
fn looks_like_chromium_profile(path: &Path) -> bool {
    path.join("Preferences").is_file()
}

/// `Local State` records the display name the user gave each profile.
fn chromium_profile_names(user_data: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = std::fs::read_to_string(user_data.join("Local State")) else {
        return map;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return map;
    };
    if let Some(cache) = json
        .pointer("/profile/info_cache")
        .and_then(|v| v.as_object())
    {
        for (dir, info) in cache {
            if let Some(name) = info.get("name").and_then(|v| v.as_str()) {
                map.insert(dir.clone(), name.to_string());
            }
        }
    }
    map
}

fn discover_firefox() -> Vec<Profile> {
    let mut out = Vec::new();
    let Some(roaming) = base_dir(Base::RoamingAppData) else {
        return out;
    };

    for (name, rel) in [
        ("Firefox", r"Mozilla\Firefox"),
        ("Firefox Dev", r"Mozilla\Firefox Developer Edition"),
        ("Tor Browser", r"tor browser\Browser\TorBrowser\Data\Browser"),
    ] {
        let root = roaming.join(rel);
        let ini = root.join("profiles.ini");
        if !ini.is_file() {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&ini) else { continue };
        for section in parse_ini(&text) {
            // Install/General sections carry no profile of their own.
            let Some(rel_path) = section.get("Path") else { continue };
            let is_relative = section
                .get("IsRelative")
                .map(|v| v.trim() != "0")
                .unwrap_or(true);
            let path = if is_relative {
                root.join(rel_path.replace('/', "\\"))
            } else {
                PathBuf::from(rel_path)
            };
            if !path.is_dir() {
                continue;
            }
            let dir_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| rel_path.clone());
            out.push(Profile {
                browser: name.to_string(),
                family: Family::Firefox,
                key: format!("{}/{}", name, dir_name),
                display_name: section.get("Name").cloned(),
                path,
            });
        }
    }

    out
}

/// Minimal INI reader: returns one map per `[Section]`.
fn parse_ini(text: &str) -> Vec<HashMap<String, String>> {
    let mut sections = Vec::new();
    let mut current: Option<HashMap<String, String>> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(sec) = current.take() {
                sections.push(sec);
            }
            current = Some(HashMap::new());
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if let Some(sec) = current.as_mut() {
                sec.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    if let Some(sec) = current.take() {
        sections.push(sec);
    }
    sections
}
