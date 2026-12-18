//! Launch only known local applications and fixed internal destinations.
//! Never run a command, path or URL supplied by a scan record.
use crate::{guide::Target, views::FindingView};
use std::{path::PathBuf, process::Command};

fn executable(browser: &str) -> Result<PathBuf, String> {
    let relative = match browser {
        "Chrome" => r"Google\Chrome\Application\chrome.exe",
        "Chrome Beta" => r"Google\Chrome Beta\Application\chrome.exe",
        "Chrome Dev" => r"Google\Chrome Dev\Application\chrome.exe",
        "Chrome Canary" => r"Google\Chrome SxS\Application\chrome.exe",
        "Chromium" => r"Chromium\Application\chrome.exe",
        "Edge" => r"Microsoft\Edge\Application\msedge.exe",
        "Edge Beta" => r"Microsoft\Edge Beta\Application\msedge.exe",
        "Brave" => r"BraveSoftware\Brave-Browser\Application\brave.exe",
        "Vivaldi" => r"Vivaldi\Application\vivaldi.exe",
        "Opera" => r"Opera\opera.exe",
        "Opera GX" => r"Opera GX\opera.exe",
        "Firefox" => r"Mozilla Firefox\firefox.exe",
        "Firefox Dev" => r"Firefox Developer Edition\firefox.exe",
        _ => {
            return Err(format!(
                "Open {browser} manually and paste the address in the profile shown."
            ));
        }
    };
    ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .flat_map(|root| [root.join(relative), root.join("Programs").join(relative)])
        .find(|path| path.is_absolute() && path.is_file())
        .ok_or_else(|| {
            format!("Could not locate {browser}. Open it manually and paste the address.")
        })
}

fn page(browser: &str, category: &str, subject: &str) -> String {
    let firefox = browser.starts_with("Firefox") || browser == "Tor Browser";
    if category.ends_with(" policy") && firefox {
        return "about:policies".into();
    }
    if firefox {
        return match (category, subject) {
            ("Extension reach", _) => "about:addons",
            ("Sensitive local data", "saved_passwords") => "about:logins",
            ("Sensitive local data", "download_records") => "about:downloads",
            ("Sensitive local data", "sync_enabled") => "about:preferences#sync",
            _ => "about:preferences#privacy",
        }
        .into();
    }
    let scheme = match browser {
        b if b.starts_with("Edge") => "edge",
        "Brave" => "brave",
        "Vivaldi" => "vivaldi",
        b if b.starts_with("Opera") => "opera",
        _ => "chrome",
    };
    let path = match (category, subject) {
        (c, _) if c.ends_with(" policy") => "policy",
        ("Extension reach", _) => "extensions",
        ("Sensitive browsing" | "Link tagging", _) => "history",
        ("Sensitive local data", "download_records") => "downloads",
        ("Sensitive local data", "saved_passwords") if scheme == "edge" => "settings/passwords",
        ("Sensitive local data", "saved_passwords") if scheme == "chrome" => {
            "password-manager/passwords"
        }
        ("Sensitive local data", "saved_passwords") => "settings/passwords",
        ("Sensitive local data", "saved_cards") => "settings/payments",
        ("Sensitive local data", "saved_addresses" | "autofill_entries") => "settings/addresses",
        ("Sensitive local data", "sync_enabled") if scheme == "edge" => "settings/profiles/sync",
        ("Sensitive local data", "sync_enabled") if scheme == "brave" => "settings/braveSync",
        ("Sensitive local data", "sync_enabled") => "settings/syncSetup",
        ("Cross-site cookies" | "Third-party state", _) if scheme == "brave" => "settings/shields",
        ("Cross-site cookies" | "Third-party state", _) => "settings/cookies",
        _ if scheme == "edge" => "settings/content/cookies",
        _ => "settings/content/all",
    };
    format!("{scheme}://{path}")
}

fn arguments(
    t: &Target,
    profiles: &[crate::model::Profile],
) -> Result<Vec<std::ffi::OsString>, String> {
    let mut matches = profiles
        .iter()
        .filter(|p| p.key == t.key && p.browser == t.browser);
    let Some(profile) = matches.next() else {
        return Err("Profile no longer found. Scan again before opening settings.".into());
    };
    if matches.next().is_some()
        || !profile.path.is_absolute()
        || (!t.name.is_empty() && profile.display_name.as_deref() != Some(t.name.as_str()))
    {
        return Err("Profile changed or ambiguous. Scan again to confirm the profile.".into());
    }
    if t.browser.starts_with("Firefox") {
        return Ok(vec![
            "-profile".into(),
            profile.path.as_os_str().into(),
            "-new-window".into(),
        ]);
    }
    if t.browser.starts_with("Opera")
        && profile
            .path
            .file_name()
            .is_some_and(|v| v == "Opera Stable" || v == "Opera GX Stable")
    {
        return Ok(vec![]);
    }
    let folder = profile
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Cannot verify this profile folder.")?;
    if t.key != format!("{}/{folder}", t.browser) {
        return Err("Profile folder did not match. Open settings manually.".into());
    }
    Ok(vec![format!("--profile-directory={folder}").into()])
}

fn open_browser(t: Option<&Target>, browser: &str, address: &str) -> Result<(), String> {
    let mut cmd = Command::new(executable(browser)?);
    if let Some(t) = t {
        cmd.args(arguments(t, &crate::profiles::discover())?);
    }
    if !browser.starts_with("Firefox") {
        cmd.arg("--new-window");
    }
    cmd.arg(address)
        .spawn()
        .map_err(|e| format!("Could not start {browser}: {e}"))?;
    Ok(())
}

fn windows_page(f: &FindingView) -> &'static str {
    match f.subject.as_str() {
        "AllowTelemetry"
        | "NumberOfSIUFInPeriod"
        | "TailoredExperiencesWithDiagnosticDataEnabled" => "ms-settings:privacy-feedback",
        "RestrictImplicitTextCollection" | "RestrictImplicitInkCollection" => {
            "ms-settings:privacy-speechtyping"
        }
        "AcceptedPrivacyPolicy" => "ms-settings:privacy-speech",
        "CortanaConsent" | "BingSearchEnabled" => "ms-settings:search-permissions",
        "Enabled" if f.detail.to_lowercase().contains("tipc") => "ms-settings:privacy-speechtyping",
        _ => "ms-settings:privacy",
    }
}

pub fn buttons(ui: &mut eframe::egui::Ui, f: &FindingView, target: Option<&Target>) {
    let policy = f
        .category
        .strip_prefix("Settings: ")
        .and_then(|s| s.strip_suffix(" policy"));
    let browser = target.map(|t| t.browser.as_str()).or(policy);
    // Chromium filters internal URLs on startup. Offer the address in the same
    // click, without simulating keystrokes in whatever window has focus.
    let copy_on_open = browser.is_some_and(|b| !b.starts_with("Firefox") && b != "Tor Browser");
    let (address, label) = if let Some(b) = browser {
        (
            page(b, &f.category, &f.subject),
            if copy_on_open {
                format!("Open {b} + copy address")
            } else {
                format!("Open {b} settings")
            },
        )
    } else if f.category.starts_with("Settings: Windows") {
        (windows_page(f).to_owned(), "Open Windows Settings".into())
    } else if f.category == "Browsing data outside the browser" {
        ("inetcpl.cpl".into(), "Open Internet Options".into())
    } else {
        return;
    };
    let id = ui.make_persistent_id(("launch", target.map(|t| &t.key), &address));
    if copy_on_open {
        ui.label(
            "If the page doesn’t open, press Ctrl+L, Ctrl+V, then Enter in the selected profile.",
        );
    }
    ui.horizontal_wrapped(|ui| {
        if browser != Some("Tor Browser") &&
            ui.add(eframe::egui::Button::new(label).wrap()).on_hover_text(&address).clicked() {
            let res = match browser {
                Some(b) => open_browser(target,b,&address),
                None => open_system(&address),
            };
            let msg = match res {
                Err(err) => err,
                Ok(()) if copy_on_open => { ui.ctx().copy_text(address.clone()); format!("Copied {address}. Check the profile before changing anything.") },
                Ok(()) if browser.is_some() => format!("Requested {address}. Check the profile. If the browser only opened a tab, use Copy address, then Ctrl+L, Ctrl+V and Enter."),
                Ok(()) => format!("Requested {address}."),
            };
            ui.data_mut(|d| d.insert_temp(id,msg));
        }
        if ui.button("Copy address").on_hover_text(&address).clicked() {
            ui.ctx().copy_text(address.clone());
            ui.data_mut(|d| d.insert_temp(id,format!("Copied {address}")));
        }
    });
    if let Some(msg) = ui.data(|d| d.get_temp::<String>(id)) {
        ui.label(msg);
    }
}

fn open_system(address: &str) -> Result<(), String> {
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|root| root.is_absolute())
        .ok_or("Cannot locate Windows.")?;
    let app = if address == "inetcpl.cpl" {
        "System32/control.exe"
    } else {
        "explorer.exe"
    };
    Command::new(root.join(app))
        .arg(address)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Family, Profile};

    #[test]
    fn profile_arguments_require_a_unique_current_match() {
        for (browser, folder, family) in [
            ("Chrome", "Profile 2", Family::Chromium),
            ("Firefox", "x.default", Family::Firefox),
        ] {
            let t = Target {
                browser: browser.into(),
                key: format!("{browser}/{folder}"),
                name: "Work".into(),
            };
            let mut p = Profile {
                browser: t.browser.clone(),
                key: t.key.clone(),
                family,
                display_name: Some(t.name.clone()),
                path: std::env::temp_dir().join(folder),
            };
            let args = arguments(&t, std::slice::from_ref(&p)).unwrap();
            if family == Family::Firefox {
                assert_eq!(args[0], "-profile");
                assert_eq!(args[1], p.path.as_os_str());
            } else {
                assert_eq!(args[0], "--profile-directory=Profile 2");
            }
            assert!(arguments(&t, &[]).is_err());
            assert!(arguments(&t, &[p.clone(), p.clone()]).is_err());
            p.display_name = Some("Personal".into());
            assert!(arguments(&t, &[p]).is_err());
        }
    }

    #[test]
    fn fixed_destinations_do_not_use_site_or_extension_names_as_urls() {
        assert_eq!(
            page("Firefox", "Sensitive local data", "saved_passwords"),
            "about:logins"
        );
        assert_eq!(
            page("Chrome", "Extension reach", "https://example.test"),
            "chrome://extensions"
        );
        assert_eq!(
            page("Edge", "Third-party state", ""),
            "edge://settings/cookies"
        );
        assert_eq!(
            page("Chrome", "Persistent tracking", "a.test"),
            "chrome://settings/content/all"
        );
        assert_eq!(
            page("Firefox", "Settings: Firefox policy", ""),
            "about:policies"
        );
        assert!(executable("Unknown").is_err());
    }
}
