//! Privacy-relevant registry values.
//!
//! Three kinds of thing are collected: Windows telemetry and personalization
//! switches, browser privacy policies (Chrome, Edge, Firefox), and the handful
//! of places where Windows itself keeps browsing-related data in the registry.
//! Scanning only reads. `user_fix` below hands the same table to the fix side,
//! so what the tool would write is the value it judged against, never a second
//! opinion kept somewhere else.

use winreg::enums::*;
use winreg::{RegKey, RegValue};

use crate::model::{RegistryRow, Verdict};

#[derive(Clone, Copy)]
enum Hive {
    CurrentUser,
    LocalMachine,
}

impl Hive {
    fn open(self, path: &str) -> Option<RegKey> {
        let root = match self {
            Hive::CurrentUser => RegKey::predef(HKEY_CURRENT_USER),
            Hive::LocalMachine => RegKey::predef(HKEY_LOCAL_MACHINE),
        };
        root.open_subkey_with_flags(path, KEY_READ).ok()
    }

    fn label(self) -> &'static str {
        match self {
            Hive::CurrentUser => "HKCU",
            Hive::LocalMachine => "HKLM",
        }
    }
}

/// The value that quietens a per-user setting, if this is one the tool can
/// set itself: `(key path, value to write)`.
///
/// Per-user only. The telemetry entries live under HKLM and are policies an
/// administrator owns, so they stay advice.
pub fn user_fix(key_path: &str, value_name: &str) -> Option<(String, u32)> {
    // Reported paths carry their hive, as `HKCU\Software\...`; the table holds
    // the path alone. Anything under HKLM is a policy and not ours to set.
    if key_path.starts_with("HKLM\\") {
        return None;
    }
    let path = key_path.strip_prefix("HKCU\\").unwrap_or(key_path);

    CHECKS.iter().find_map(|c| {
        let matches = matches!(c.hive, Hive::CurrentUser)
            && c.path.eq_ignore_ascii_case(path)
            && c.name.eq_ignore_ascii_case(value_name);
        match (matches, c.expect) {
            (true, Expect::QuietWhen(want)) => Some((c.path.to_string(), want)),
            _ => None,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_setting_offers_the_value_the_scan_judged_against() {
        // The path as the scan reports it, hive and all.
        let found = user_fix(
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            "Enabled",
        );
        assert_eq!(
            found,
            Some((
                r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo".to_string(),
                0
            ))
        );
    }

    #[test]
    fn policies_and_unknown_values_are_not_ours_to_set() {
        // Machine-wide telemetry policy: an administrator owns it.
        assert_eq!(
            user_fix(
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "AllowTelemetry"
            ),
            None
        );
        // Which browser opens links is reported, not judged, so not fixable.
        assert_eq!(
            user_fix(
                r"HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
                "ProgId"
            ),
            None
        );
        assert_eq!(user_fix(r"HKCU\Software\Nothing\Here", "Enabled"), None);
    }
}

/// What a privacy-preserving value looks like for a given setting.
#[derive(Clone, Copy)]
enum Expect {
    /// Data collection is off when the number equals this.
    QuietWhen(u32),
    /// Purely informational: report the value, judge nothing.
    Info,
}

struct Check {
    area: &'static str,
    hive: Hive,
    path: &'static str,
    name: &'static str,
    meaning: &'static str,
    expect: Expect,
}

const CHECKS: &[Check] = &[
    // ---- Windows personalization and telemetry -------------------------
    Check {
        area: "Windows privacy",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        name: "Enabled",
        meaning: "Advertising ID apps can use to profile you across apps",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows privacy",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Windows\CurrentVersion\Privacy",
        name: "TailoredExperiencesWithDiagnosticDataEnabled",
        meaning: "Tailored experiences built from your diagnostic data",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows privacy",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\InputPersonalization",
        name: "RestrictImplicitTextCollection",
        meaning: "Typing samples collected for personalization (1 = restricted)",
        expect: Expect::QuietWhen(1),
    },
    Check {
        area: "Windows privacy",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\InputPersonalization",
        name: "RestrictImplicitInkCollection",
        meaning: "Inking samples collected for personalization (1 = restricted)",
        expect: Expect::QuietWhen(1),
    },
    Check {
        area: "Windows privacy",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Input\TIPC",
        name: "Enabled",
        meaning: "Typing insights telemetry",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows privacy",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Personalization\Settings",
        name: "AcceptedPrivacyPolicy",
        meaning: "Speech, inking and typing personalization consent",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows privacy",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SilentInstalledAppsEnabled",
        meaning: "Silent app installs driven by Microsoft suggestions",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows privacy",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        name: "SubscribedContent-338393Enabled",
        meaning: "Suggested content in Settings",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows privacy",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Siuf\Rules",
        name: "NumberOfSIUFInPeriod",
        meaning: "How often Windows asks for feedback (0 = never)",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows search",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Windows\CurrentVersion\Search",
        name: "BingSearchEnabled",
        meaning: "Start-menu searches sent to Bing",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows search",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Windows\CurrentVersion\Search",
        name: "CortanaConsent",
        meaning: "Cortana web-search consent",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows telemetry",
        hive: Hive::LocalMachine,
        path: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
        name: "AllowTelemetry",
        meaning: "Diagnostic data level policy (0 = security only)",
        expect: Expect::QuietWhen(0),
    },
    Check {
        area: "Windows telemetry",
        hive: Hive::LocalMachine,
        path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection",
        name: "AllowTelemetry",
        meaning: "Diagnostic data level (0 = security only)",
        expect: Expect::QuietWhen(0),
    },
    // ---- Default browser ------------------------------------------------
    Check {
        area: "Browser setup",
        hive: Hive::CurrentUser,
        path: r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
        name: "ProgId",
        meaning: "Which browser handles https links",
        expect: Expect::Info,
    },
];

/// Policy keys worth dumping whole, so settings we have no rule for still show up.
const POLICY_KEYS: &[(&str, Hive, &str)] = &[
    ("Chrome policy", Hive::LocalMachine, r"SOFTWARE\Policies\Google\Chrome"),
    ("Chrome policy", Hive::CurrentUser, r"SOFTWARE\Policies\Google\Chrome"),
    ("Edge policy", Hive::LocalMachine, r"SOFTWARE\Policies\Microsoft\Edge"),
    ("Edge policy", Hive::CurrentUser, r"SOFTWARE\Policies\Microsoft\Edge"),
    ("Firefox policy", Hive::LocalMachine, r"SOFTWARE\Policies\Mozilla\Firefox"),
    ("Brave policy", Hive::LocalMachine, r"SOFTWARE\Policies\BraveSoftware\Brave"),
];

/// Browser policies where we know which value is the private one.
const POLICY_EXPECTATIONS: &[(&str, u32, &str)] = &[
    ("MetricsReportingEnabled", 0, "Usage and crash metrics sent to the vendor"),
    ("BlockThirdPartyCookies", 1, "Third-party cookies blocked"),
    ("DiagnosticData", 0, "Diagnostic data sent to Microsoft"),
    ("PersonalizationReportingEnabled", 0, "Browsing used for ad and content personalization"),
    ("UserFeedbackAllowed", 0, "In-browser feedback uploads"),
    ("SearchSuggestEnabled", 0, "Keystrokes in the address bar sent to the search engine"),
    ("PrivacySandboxAdTopicsEnabled", 0, "Topics advertising API (interest inference in the browser)"),
    ("PrivacySandboxSiteEnabledAdsEnabled", 0, "Site-suggested ads API"),
    ("PrivacySandboxAdMeasurementEnabled", 0, "Ad conversion measurement API"),
    ("SyncDisabled", 1, "Browser sync to a vendor account"),
    ("DisableTelemetry", 1, "Firefox telemetry"),
    ("DisableFirefoxStudies", 1, "Firefox studies and experiments"),
    ("NetworkPredictionOptions", 2, "Pre-resolving and pre-connecting to sites you have not opened"),
];

pub fn scan() -> Vec<RegistryRow> {
    let mut out = Vec::new();

    for c in CHECKS {
        let key_path = format!("{}\\{}", c.hive.label(), c.path);
        let value = c.hive.open(c.path).and_then(|k| read_value(&k, c.name));
        let verdict = match (&value, c.expect) {
            (None, _) => Verdict::NotSet,
            (Some(_), Expect::Info) => Verdict::Info,
            (Some(v), Expect::QuietWhen(good)) => match v.number {
                Some(n) if n == good as i64 => Verdict::Ok,
                Some(_) => Verdict::Attention,
                None => Verdict::Info,
            },
        };
        out.push(RegistryRow {
            area: c.area.to_string(),
            key_path,
            value_name: c.name.to_string(),
            value_data: value.map(|v| v.display),
            meaning: c.meaning.to_string(),
            verdict,
        });
    }

    out.extend(policy_dump());
    out.extend(typed_urls());
    out.extend(installed_browsers());
    out
}

/// Every value under each browser's policy key, judged where we have a rule.
fn policy_dump() -> Vec<RegistryRow> {
    let mut out = Vec::new();

    for (area, hive, path) in POLICY_KEYS {
        let Some(key) = hive.open(path) else { continue };
        let key_path = format!("{}\\{}", hive.label(), path);

        for item in key.enum_values() {
            let Ok((name, raw)) = item else { continue };
            let v = stringify(&raw);
            let known = POLICY_EXPECTATIONS.iter().find(|(n, _, _)| *n == name);
            let (meaning, verdict) = match known {
                Some((_, good, meaning)) => {
                    let verdict = match v.number {
                        Some(n) if n == *good as i64 => Verdict::Ok,
                        Some(_) => Verdict::Attention,
                        None => Verdict::Info,
                    };
                    (meaning.to_string(), verdict)
                }
                None => ("Browser policy in force".to_string(), Verdict::Info),
            };
            out.push(RegistryRow {
                area: area.to_string(),
                key_path: key_path.clone(),
                value_name: name,
                value_data: Some(v.display),
                meaning,
                verdict,
            });
        }
    }

    out
}

/// URLs typed into the legacy Windows shell / Internet Explorer are kept in the
/// registry, outside any browser profile, and survive clearing browser history.
fn typed_urls() -> Vec<RegistryRow> {
    let path = r"Software\Microsoft\Internet Explorer\TypedURLs";
    let Some(key) = Hive::CurrentUser.open(path) else {
        return Vec::new();
    };
    let key_path = format!("HKCU\\{path}");

    key.enum_values()
        .filter_map(|item| item.ok())
        .map(|(name, raw)| RegistryRow {
            area: "Browsing data in registry".to_string(),
            key_path: key_path.clone(),
            value_name: name,
            value_data: Some(stringify(&raw).display),
            meaning: "URL kept in the registry by the Windows shell; clearing browser history does not remove it".to_string(),
            verdict: Verdict::Attention,
        })
        .collect()
}

/// Which browsers are registered on this machine — useful context for the report.
fn installed_browsers() -> Vec<RegistryRow> {
    let path = r"SOFTWARE\Clients\StartMenuInternet";
    let Some(key) = Hive::LocalMachine.open(path) else {
        return Vec::new();
    };
    let key_path = format!("HKLM\\{path}");

    key.enum_keys()
        .filter_map(|k| k.ok())
        .map(|name| RegistryRow {
            area: "Browser setup".to_string(),
            key_path: key_path.clone(),
            value_name: name.clone(),
            value_data: Some(name),
            meaning: "Browser registered on this machine".to_string(),
            verdict: Verdict::Info,
        })
        .collect()
}

struct Value {
    display: String,
    number: Option<i64>,
}

fn read_value(key: &RegKey, name: &str) -> Option<Value> {
    let raw = key.get_raw_value(name).ok()?;
    Some(stringify(&raw))
}

/// Render a registry value as text, and as a number when it is one.
fn stringify(raw: &RegValue) -> Value {
    match raw.vtype {
        REG_DWORD => {
            let n = u32::from_le_bytes(take4(&raw.bytes)) as i64;
            Value {
                display: n.to_string(),
                number: Some(n),
            }
        }
        REG_QWORD => {
            let n = u64::from_le_bytes(take8(&raw.bytes)) as i64;
            Value {
                display: n.to_string(),
                number: Some(n),
            }
        }
        REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ => {
            let s = from_utf16(&raw.bytes);
            let number = s.trim().parse::<i64>().ok();
            Value { display: s, number }
        }
        _ => {
            let hex: String = raw
                .bytes
                .iter()
                .take(32)
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            Value {
                display: format!("<binary {} bytes> {hex}", raw.bytes.len()),
                number: None,
            }
        }
    }
}

fn take4(b: &[u8]) -> [u8; 4] {
    let mut out = [0u8; 4];
    for (i, v) in b.iter().take(4).enumerate() {
        out[i] = *v;
    }
    out
}

fn take8(b: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    for (i, v) in b.iter().take(8).enumerate() {
        out[i] = *v;
    }
    out
}

fn from_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}
