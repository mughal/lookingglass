//! Installed extensions and the permissions they declare.
//!
//! An extension with broad host access can read every page you open, so its
//! declared permissions matter as much as any cookie.

use anyhow::Result;
use std::path::Path;

use crate::model::{ExtensionRow, Family, Profile};

pub fn scan(p: &Profile) -> Result<Vec<ExtensionRow>> {
    match p.family {
        Family::Chromium => Ok(chromium(p)),
        Family::Firefox => Ok(firefox(p)),
    }
}

fn chromium(p: &Profile) -> Vec<ExtensionRow> {
    let dir = p.path.join("Extensions");
    if !dir.is_dir() {
        return Vec::new();
    }

    let states = chromium_states(&p.path);
    let mut out = Vec::new();

    let Ok(ids) = std::fs::read_dir(&dir) else {
        return out;
    };
    for id_entry in ids.filter_map(|e| e.ok()) {
        if !id_entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let ext_id = id_entry.file_name().to_string_lossy().to_string();

        // Each extension keeps one directory per installed version; read the newest.
        let mut versions: Vec<_> = std::fs::read_dir(id_entry.path())
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|e| e.path())
            .collect();
        versions.sort();
        let Some(vdir) = versions.last() else { continue };

        let Ok(text) = std::fs::read_to_string(vdir.join("manifest.json")) else {
            continue;
        };
        let Ok(m) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };

        let raw_name = m
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("(unnamed)")
            .to_string();
        let name = resolve_message(&raw_name, vdir, &m).unwrap_or(raw_name);

        let version = m
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();

        let mut permissions = string_array(m.get("permissions"));
        let mut host_permissions = string_array(m.get("host_permissions"));

        // Manifest V2 mixes host patterns into `permissions`.
        let (hosts, perms): (Vec<String>, Vec<String>) =
            permissions.drain(..).partition(|s| looks_like_host_pattern(s));
        permissions = perms;
        host_permissions.extend(hosts);

        // Content script matches are host access too.
        if let Some(scripts) = m.get("content_scripts").and_then(|v| v.as_array()) {
            for s in scripts {
                host_permissions.extend(string_array(s.get("matches")));
            }
        }

        permissions.extend(
            string_array(m.get("optional_permissions"))
                .into_iter()
                .map(|p| format!("{p} (optional)")),
        );

        host_permissions.sort();
        host_permissions.dedup();
        permissions.sort();
        permissions.dedup();

        out.push(ExtensionRow {
            enabled: states.get(&ext_id).copied(),
            ext_id,
            name,
            version,
            permissions,
            host_permissions,
        });
    }

    out
}

/// Enabled/disabled state, as recorded in the profile's preference files.
fn chromium_states(profile: &Path) -> std::collections::HashMap<String, bool> {
    let mut map = std::collections::HashMap::new();
    for file in ["Preferences", "Secure Preferences"] {
        let Ok(text) = std::fs::read_to_string(profile.join(file)) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        if let Some(settings) = json
            .pointer("/extensions/settings")
            .and_then(|v| v.as_object())
        {
            for (id, cfg) in settings {
                // state: 0 disabled, 1 enabled, 2 externally uninstalled.
                if let Some(state) = cfg.get("state").and_then(|v| v.as_i64()) {
                    map.insert(id.clone(), state == 1);
                }
            }
        }
    }
    map
}

/// Resolve a `__MSG_name__` placeholder against the extension's own locale files.
fn resolve_message(raw: &str, vdir: &Path, manifest: &serde_json::Value) -> Option<String> {
    let key = raw.strip_prefix("__MSG_")?.strip_suffix("__")?;
    let default_locale = manifest
        .get("default_locale")
        .and_then(|v| v.as_str())
        .unwrap_or("en");

    for locale in [default_locale, "en", "en_US"] {
        let path = vdir.join("_locales").join(locale).join("messages.json");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        // Message keys are matched case-insensitively by Chromium.
        if let Some(obj) = json.as_object() {
            for (k, v) in obj {
                if k.eq_ignore_ascii_case(key) {
                    if let Some(msg) = v.get("message").and_then(|m| m.as_str()) {
                        return Some(msg.to_string());
                    }
                }
            }
        }
    }
    None
}

fn firefox(p: &Profile) -> Vec<ExtensionRow> {
    let path = p.path.join("extensions.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    let Some(addons) = json.get("addons").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for a in addons {
        let kind = a.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if kind != "extension" {
            continue;
        }
        // Firefox ships its own built-in extensions; they are not user installs.
        let location = a.get("location").and_then(|v| v.as_str()).unwrap_or("");
        if location.starts_with("app-") {
            continue;
        }

        let ext_id = a
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("(unknown)")
            .to_string();
        let name = a
            .pointer("/defaultLocale/name")
            .and_then(|v| v.as_str())
            .unwrap_or("(unnamed)")
            .to_string();
        let version = a
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();

        out.push(ExtensionRow {
            ext_id,
            name,
            version,
            enabled: a.get("active").and_then(|v| v.as_bool()),
            permissions: string_array(a.pointer("/userPermissions/permissions")),
            host_permissions: string_array(a.pointer("/userPermissions/origins")),
        });
    }
    out
}

fn string_array(v: Option<&serde_json::Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn looks_like_host_pattern(s: &str) -> bool {
    s.contains("://") || s == "<all_urls>" || s.starts_with("*.")
}
