use rusqlite::{Connection, params};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub browser: String,
    pub key: String,
    pub name: String,
}

impl Target {
    pub fn label(&self) -> String {
        let folder = self
            .key
            .split_once('/')
            .map_or(self.key.as_str(), |(_, folder)| folder);
        if self.name.is_empty() || self.name == folder {
            format!("{} · {}", self.browser, folder)
        } else {
            format!("{} · {} ({})", self.browser, self.name, folder)
        }
    }
}

// Keep the profile name and folder as they were at scan time, even if later
// scans rename the profile, reclassify a domain, or remove saved pages.
pub fn encode(targets: &[Target]) -> String {
    Value::Array(
        targets
            .iter()
            .map(|t| serde_json::json!([t.browser, t.key, t.name]))
            .collect(),
    )
    .to_string()
}

pub fn decode(json: &str) -> Vec<Target> {
    serde_json::from_str::<Vec<[String; 3]>>(json)
        .unwrap_or_default()
        .into_iter()
        .map(|[browser, key, name]| Target { browser, key, name })
        .collect()
}

pub fn resolve(
    conn: &Connection,
    run: i64,
    category: &str,
    subject: &str,
    detail: &str,
) -> rusqlite::Result<Vec<Target>> {
    let mut key = subject;
    let source = match category {
        "Persistent tracking" | "Unaccounted site storage" if !subject.is_empty() => {
            "SELECT s.profile_id FROM storage_origins s JOIN domains d ON d.id=s.domain_id
                WHERE s.run_id=?1 AND d.host=?2 UNION SELECT c.profile_id FROM cookies c
                JOIN domains d ON d.id=c.domain_id WHERE c.run_id=?1 AND d.host=?2"
        }
        "Third-party state" => {
            "SELECT c.profile_id FROM cookies c WHERE c.run_id=?1
            AND NOT EXISTS (SELECT 1 FROM domain_activity a WHERE a.run_id=?1
                AND a.domain_id=c.domain_id AND a.visit_count>0)"
        }
        "Sensitive local data" => {
            "SELECT profile_id FROM data_stores WHERE run_id=?1 AND store=?2 AND item_count>0"
        }
        "Extension reach" => {
            // Older findings store the extension ID at the end of the detail.
            let Some((_, id)) = detail.rsplit_once("Extension id ") else {
                return Ok(vec![]);
            };
            key = id.strip_suffix('.').unwrap_or(id);
            "SELECT profile_id FROM extensions WHERE run_id=?1 AND ext_id=?2 AND risk>=40"
        }
        "Cross-site cookies" => {
            "SELECT profile_id FROM cookies WHERE run_id=?1 AND samesite='None'"
        }
        "Cookie lifetime" => {
            "SELECT profile_id FROM cookies WHERE run_id=?1 AND expires_at >
            (SELECT started_at FROM scan_runs WHERE id=?1) + 31536000000"
        }
        "Sensitive browsing" => {
            "SELECT a.profile_id FROM domain_activity a JOIN domains d ON d.id=a.domain_id
            WHERE a.run_id=?1 AND a.visit_count>0 AND d.sensitive_category IS NOT NULL"
        }
        "Link tagging" => {
            "SELECT profile_id FROM urls WHERE run_id=?1 AND tracking_params IS NOT NULL"
        }
        "Persistent tracking" | "Unaccounted site storage" => {
            key = category;
            "SELECT s.profile_id FROM storage_origins s JOIN domains d ON d.id=s.domain_id
                WHERE s.run_id=?1 AND s.kind IN ('local_storage','indexeddb','service_worker','cache_storage')
                AND CASE WHEN ?2='Persistent tracking' THEN d.classification NOT IN ('first_party','unknown','cdn')
                    ELSE COALESCE(d.classification,'unknown')='unknown' END"
        }
        _ => return Ok(vec![]),
    };
    let sql = format!(
        "SELECT browser,profile_key,COALESCE(display_name,'') FROM profiles
        WHERE id IN ({source}) ORDER BY browser,profile_key"
    );
    let mut stmt = conn.prepare(&sql)?;
    let args = if stmt.parameter_count() == 2 {
        params![run, key]
    } else {
        params![run]
    };
    stmt.query_map(args, |r| {
        Ok(Target {
            browser: r.get(0)?,
            key: r.get(1)?,
            name: r.get(2)?,
        })
    })?
    .collect()
}

impl Target {
    fn start(&self) -> String {
        let browser = &self.browser;
        let folder = self
            .key
            .split_once('/')
            .map_or(&*self.key, |(_, path)| path);
        let profile = if self.name.is_empty() {
            folder
        } else {
            &self.name
        };
        if browser.starts_with("Firefox") {
            return format!(
                "Open {browser} and type about:profiles in the address bar. Find {profile} and check that its Root Directory ends in {folder}. If it isn't active, choose Launch profile in new browser."
            );
        }
        if browser.starts_with("Opera") {
            return format!(
                "Open {browser} and enter opera://about. Check that the Profile path matches the one under Profiles for {}.",
                self.key
            );
        }
        if browser == "Tor Browser" {
            return format!(
                "Open Tor Browser and enter about:support. Verify that the Profile Folder ends in {folder} before continuing."
            );
        }
        let page = match browser.as_str() {
            b if b.starts_with("Edge") => "edge://version",
            "Brave" => "brave://version",
            "Vivaldi" => "vivaldi://about",
            _ => "chrome://version",
        };
        format!(
            "Open {browser}. Use the profile menu to select {profile}. Enter {page} in the address bar and check that Profile Path ends in {folder}."
        )
    }

    pub fn steps(&self, category: &str, subject: &str) -> Vec<String> {
        let mut result = vec![self.start()];
        let browser = self.browser.as_str();
        let firefox = browser.starts_with("Firefox") || browser == "Tor Browser";
        let edge = browser.starts_with("Edge");
        let opera = browser.starts_with("Opera");
        let brave = browser == "Brave";
        let vivaldi = browser == "Vivaldi";
        let settings = if firefox {
            "about:preferences#privacy"
        } else if edge {
            "edge://settings"
        } else if opera {
            "opera://settings"
        } else if brave {
            "brave://settings"
        } else if vivaldi {
            "Vivaldi menu → Settings"
        } else {
            "chrome://settings"
        };
        let mut add = |text: &str| result.push(text.to_string());
        match category {
            "Extension reach" => {
                let page = if firefox {
                    "about:addons"
                } else if edge {
                    "edge://extensions"
                } else if opera {
                    "opera://extensions"
                } else if brave {
                    "brave://extensions"
                } else if vivaldi {
                    "vivaldi://extensions"
                } else {
                    "chrome://extensions"
                };
                add(&format!(
                    "Enter {page} in the address bar. Find “{subject}” in Extensions and check its publisher."
                ));
                if firefox {
                    add(
                        "Select the extension and open Permissions. Turn off optional permissions you do not need. Required permissions cannot be switched off individually.",
                    );
                } else {
                    add(
                        "Select Details. If Site access is available, limit it to specific sites or allow access only when you select the extension.",
                    );
                }
                add(
                    "If you do not recognise it, disable it first. Test your usual sites before deciding whether to remove it.",
                );
            }
            "Persistent tracking" | "Cross-site cookies" if browser != "Tor Browser" => {
                add(if firefox {
                    "Enter about:preferences#privacy. Under Enhanced Tracking Protection, review Standard and Strict. Select Strict for stronger blocking and reload your tabs."
                } else if edge {
                    "Enter edge://settings. Search for cookies, open Cookies and turn on Block third-party cookies."
                } else if brave {
                    "Enter brave://settings/shields. Under Block cookies, select the option to block third-party cookies."
                } else if vivaldi {
                    "Open Settings → Privacy and Security → Cookies. Select the option to block third-party cookies."
                } else if opera {
                    "Press Alt+P and search for cookies. Open the cookie controls and choose Block third-party cookies."
                } else {
                    "Enter chrome://settings/cookies. Under Third-party cookies, select Block third-party cookies."
                });
                add(
                    "Test sign-ins and payments. If a trusted site stops working, review its exception settings before making a broader change.",
                );
                if category == "Persistent tracking" {
                    add(&self.site_data());
                    add(
                        "Blocking future tracking leaves existing data in place. Clearing a site can sign you out or erase offline work.",
                    );
                }
            }
            "Cookie lifetime"
            | "Unaccounted site storage"
            | "Persistent tracking"
            | "Cross-site cookies" => {
                let tab = if category.contains("storage") {
                    "Site storage"
                } else {
                    "Cookies"
                };
                add(&format!(
                    "In Looking Glass, open {tab}. Find a site whose Profile column shows {}. Note the exact domain.",
                    self.key
                ));
                add(&self.site_data());
                add(if firefox {
                    "Select the matching domain, choose Remove Selected, then Save Changes. Confirm only if you can lose that site's sign-in and local data."
                } else {
                    "Use the delete control beside that domain only. Save work first. This can sign you out and erase local data."
                });
            }
            "Sensitive browsing" => {
                add(if firefox {
                    "Press Ctrl+Shift+H to open the History Library. Search for the site and check the date."
                } else {
                    "Press Ctrl+H to open History. Search for the site and check the date."
                });
                add(
                    "The category is a guess. Check history sync before deleting anything because other devices may be affected.",
                );
                add(if firefox {
                    "Right-click only the intended visit and choose Delete Page. Avoid Forget About This Site if you want to keep other data."
                } else {
                    "Select only the entries you intend to remove. Choose Delete or Remove from history and review the confirmation."
                });
            }
            "Link tagging" => {
                add(&format!(
                    "In {browser}, press Ctrl+L to inspect a page address before sharing it. Look for campaign fields such as utm_source or gclid."
                ));
                add(
                    "Use the site's share option when possible. Keep the original link and remove only campaign fields you recognise from a copy.",
                );
                add(if firefox {
                    "Press Ctrl+Shift+P to open a private window. Test the edited public link there. Never share password reset or sign-in links."
                } else {
                    "Press Ctrl+Shift+N to test the edited public link in a private window. Never share password reset or sign-in links."
                });
            }
            "Sensitive local data" => match subject {
                "saved_passwords" => {
                    add(if firefox {
                        "Enter about:logins in the address bar. Search by website and select the saved login."
                    } else if edge {
                        "Open Settings and more → Settings → Passwords and autofill → Microsoft Password Manager. Find the website."
                    } else if brave {
                        "Open the Brave menu → Passwords and autofill → Password Manager. Search for the website."
                    } else if opera {
                        "Press Alt+P. Search for Password Manager, open it and find the website."
                    } else if vivaldi {
                        "Open Settings → Privacy and Security → Passwords. Find the site in Saved Passwords."
                    } else if browser == "Chromium" {
                        "Open chrome://password-manager/passwords and find the website."
                    } else {
                        "Open the three-dot menu → Passwords and autofill → Google Password Manager. Select the website."
                    });
                    add(
                        "Confirm you can still sign in or recover the account. Check whether removing a saved login will sync to other devices.",
                    );
                    add(if firefox {
                        "For an obsolete login, choose Remove and review the confirmation. This leaves the website password unchanged."
                    } else {
                        "Unlock the entry if prompted. Use Delete only for an obsolete login. This leaves the website password unchanged."
                    });
                }
                "saved_cards" | "saved_addresses" => {
                    let section = if subject == "saved_cards" {
                        "Payment methods"
                    } else if edge {
                        "Personal info"
                    } else {
                        "Addresses and more"
                    };
                    add(&format!(
                        "Open {settings}. Search for {section} and open the matching list."
                    ));
                    add(
                        "Check whether the entry is local or managed by a synced account. Use the menu beside the specific entry to edit or remove it.",
                    );
                    add(&format!(
                        "Review the remaining entries in {section} before closing {browser}."
                    ));
                }
                "sync_enabled" => {
                    add(if edge {
                        "Enter edge://settings/profiles/sync. Check the account at the top."
                    } else if brave {
                        "Enter brave://settings/braveSync and review the devices in this sync chain."
                    } else if opera {
                        "Open the Opera account menu and choose Synchronization. Check the signed-in account."
                    } else if vivaldi {
                        "Open Settings → Sync and verify your Vivaldi account."
                    } else {
                        "Open chrome://settings/syncSetup. Select Manage what you sync, then Customize sync."
                    });
                    add(
                        "Review History, Passwords and Autofill. Switch off the categories you want to keep local. Check prompts about other devices before confirming.",
                    );
                    add(
                        "Check previously synced copies separately. Turning off sync may leave existing copies online.",
                    );
                }
                _ => add(&format!(
                    "Open {settings} and review the entry for {subject}."
                )),
            },
            _ => {}
        }
        result
    }

    fn site_data(&self) -> String {
        let page = match self.browser.as_str() {
            b if b.starts_with("Firefox") || b == "Tor Browser" => {
                "about:preferences#privacy → Cookies and Site Data → Manage Data"
            }
            b if b.starts_with("Edge") => {
                "edge://settings → Cookies → See all cookies and site data"
            }
            "Brave" => "brave://settings/content/all",
            "Vivaldi" => "Settings → Privacy and Security → Cookies → Show Saved Cookies",
            b if b.starts_with("Opera") => {
                "opera://settings → Privacy and security → Site settings → View permissions and data stored across sites"
            }
            _ => "chrome://settings/content/all",
        };
        format!(
            "In {}, open {page}. Search for the exact domain.",
            self.browser
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_follow_scan_evidence_and_survive_renaming() {
        let temp = tempfile::tempdir().unwrap();
        let mut db = crate::db::Store::open(&temp.path().join("audit.db")).unwrap();
        let run = db.begin_run("test").unwrap();
        assert_eq!(run, 1);
        db.conn
            .execute_batch(
                "
            INSERT INTO profiles VALUES
              (1,'Chrome','chromium','Chrome/Profile 2','Work','a',1,1),
              (2,'Firefox','firefox','Firefox/xyz.default','Personal','b',1,1),
              (3,'Chrome','chromium','Chrome/Default','Unused','c',1,1);
            INSERT INTO data_stores(run_id,profile_id,store,item_count,note) VALUES
              (1,1,'saved_passwords',2,'test'), (1,2,'saved_passwords',1,'test'),
              (1,3,'saved_passwords',0,'test'), (2,3,'saved_passwords',2,'test');
            INSERT INTO extensions(run_id,profile_id,ext_id,name,risk,risk_notes) VALUES
              (1,1,'alpha','Same name',70,'can read pages'),
              (1,2,'beta','Same name',60,'can read pages');
            INSERT INTO domains(id,host,classification,sensitive_category) VALUES
              (1,'a.test','unknown','health'),(2,'b.test','ads',NULL);
            INSERT INTO domain_activity(run_id,profile_id,domain_id,visit_count) VALUES(1,2,1,1);
            INSERT INTO storage_origins(run_id,profile_id,domain_id,origin,kind) VALUES
              (1,1,1,'a.test','indexeddb'),(1,2,2,'b.test','service_worker');
            INSERT INTO cookies(run_id,profile_id,domain_id,name,samesite,expires_at) VALUES
              (1,2,1,'test','None',NULL),(1,1,2,'test','Strict',9999999999999);
        ",
            )
            .unwrap();
        let tagged = Target {
            browser: "Firefox".into(),
            name: "Personal".into(),
            key: "Firefox/xyz.default".into(),
        };
        let findings = crate::analysis::findings(&db, run, Some((1, 1))).unwrap();
        db.write_findings(run, &findings, &[tagged]).unwrap();
        db.conn
            .execute("UPDATE profiles SET display_name='Renamed'", [])
            .unwrap();
        let rows = crate::views::findings(&db.conn, run).unwrap();
        let find = |cat: &str| {
            rows.iter()
                .find(|f| f.category == cat && f.fix.is_empty())
                .unwrap()
        };
        let passwords = &find("Sensitive local data").targets;
        assert_eq!(passwords.len(), 2);
        for (target, name, route) in [
            (&passwords[0], "Work", "Google Password Manager"),
            (&passwords[1], "Personal", "about:logins"),
        ] {
            let guide = target.steps("Sensitive local data", "saved_passwords");
            assert!(guide[0].contains(name));
            assert!(guide[1].contains(route));
        }
        let extensions: Vec<_> = rows
            .iter()
            .filter(|f| f.category == "Extension reach")
            .collect();
        assert_eq!(extensions.len(), 2);
        for f in extensions {
            assert_eq!(f.targets.len(), 1);
            assert_eq!(
                f.targets[0].browser,
                if f.detail.contains("alpha") {
                    "Chrome"
                } else {
                    "Firefox"
                }
            );
        }
        for (category, browser) in [
            ("Link tagging", "Firefox"),
            ("Cross-site cookies", "Firefox"),
            ("Cookie lifetime", "Chrome"),
            ("Sensitive browsing", "Firefox"),
            ("Unaccounted site storage", "Chrome"),
            ("Persistent tracking", "Firefox"),
        ] {
            let targets = &find(category).targets;
            assert_eq!(targets.len(), 1, "{category}");
            assert_eq!(targets[0].browser, browser, "{category}");
            assert!(targets[0].steps(category, "").len() >= 3);
        }
    }
}
