use crate::views::FindingView;
use eframe::egui;
use egui::RichText;

fn system_steps(f: &FindingView) -> Vec<String> {
    if let Some(browser) = f
        .category
        .strip_prefix("Settings: ")
        .and_then(|name| name.strip_suffix(" policy"))
    {
        let page = match browser {
            "Edge" => "edge://policy",
            "Brave" => "brave://policy",
            "Firefox" => "about:policies",
            _ => "chrome://policy",
        };
        return vec![
            format!("Open {browser} and enter {page} in the address bar."),
            format!("Find {} and compare its value with the one above.",f.subject),
            "If enforced, ask your device administrator about this policy. Leave the registry key intact.".into(),
        ];
    }
    vec![
        "Press Windows key + I to open Windows Settings.".into(),
        f.action.clone(),
        "If the control is locked, ask the device administrator. Otherwise, scan again to check the change.".into()
    ]
}

fn numbered(ui: &mut egui::Ui, steps: Vec<String>, color: egui::Color32) {
    for (i, step) in steps.iter().enumerate() {
        ui.horizontal_top(|ui| {
            ui.label(RichText::new(format!("{}.", i + 1)).strong().color(color));
            ui.add(egui::Label::new(step).wrap());
        });
        ui.add_space(4.0);
    }
}

pub fn reading_style(ui: &mut egui::Ui, size: f32) {
    let style = ui.style_mut();
    for key in [egui::TextStyle::Body, egui::TextStyle::Button] {
        style
            .text_styles
            .insert(key, egui::FontId::proportional(size));
    }
    style.spacing.button_padding = egui::vec2(12.0, 7.0);
    style.spacing.item_spacing.y = 7.0;
}

pub fn text_size(ui: &mut egui::Ui, size: &mut f32) {
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Text size").size(16.0));
        for (label, value) in [("Regular", 17.0), ("Large", 20.0), ("Extra large", 23.0)] {
            ui.selectable_value(size, value, RichText::new(label).size(16.0));
        }
    });
}

pub fn show(
    ui: &mut egui::Ui,
    f: &FindingView,
    size: f32,
    color: egui::Color32,
) -> Option<crate::fix::Fix> {
    let mut request = None;
    let fix = crate::fix::Fix::parse(&f.fix);
    let manual = !f.handled && fix.is_none() && !f.action.is_empty();
    let fill = ui.visuals().panel_fill;
    egui::Frame::group(ui.style())
        .fill(fill)
        .corner_radius(12)
        .inner_margin(18)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            reading_style(ui, size);
            ui.horizontal_wrapped(|ui| {
                egui::Frame::new()
                    .fill(color.gamma_multiply(0.12))
                    .corner_radius(6)
                    .inner_margin(egui::Margin::symmetric(9, 4))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(f.severity.to_uppercase())
                                .color(color)
                                .strong()
                                .size(size - 2.0),
                        );
                    });
                ui.label(RichText::new(&f.category).size(size - 1.0));
            });
            ui.label(RichText::new(&f.title).strong().size(size + 5.0));
            if !f.detail.is_empty() {
                ui.label(&f.detail);
            }
            ui.add_space(3.0);
            ui.separator();
            if f.handled {
                ui.strong("Completed since this scan. See Fixed for the change record.");
            } else if let Some(fix) = fix {
                ui.strong("Looking Glass can help");
                ui.label("Preview the change first. Nothing changes until you confirm.");
                let button = egui::Button::new(
                    RichText::new(fix.button_label())
                        .color(egui::Color32::WHITE)
                        .strong(),
                )
                .fill(egui::Color32::from_rgb(15, 107, 105));
                if ui.add(button).clicked() {
                    request = Some(fix);
                }
            } else if manual {
                if f.category.starts_with("Settings: ") {
                    ui.strong("Windows setting or browser policy · applies beyond one profile");
                    crate::launch::buttons(ui, f, None);
                    egui::CollapsingHeader::new(RichText::new("Step-by-step guide").size(size))
                        .id_salt("system").show(ui, |ui| numbered(ui,system_steps(f),color));
                } else if f.targets.is_empty() {
                    ui.label("This scan cannot identify the affected profile. Scan again before changing browser settings.");
                } else {
                    ui.strong("Choose an affected profile for step-by-step instructions");
                    for target in &f.targets {
                        ui.add_space(5.0);
                        ui.add(egui::Label::new(RichText::new(target.label()).size(size).strong()).wrap());
                        crate::launch::buttons(ui, f, Some(target));
                        egui::CollapsingHeader::new(RichText::new("Step-by-step guide").size(size))
                            .id_salt(("profile", &target.key))
                            .show(ui, |ui| numbered(ui,target.steps(&f.category, &f.subject),color));
                    }
                }
            } else {
                ui.label("For information only. No action needed.");
            }
            if !manual {
                crate::launch::buttons(ui, f, None);
                for target in &f.targets {
                    ui.add(egui::Label::new(RichText::new(target.label()).strong()).wrap());
                    crate::launch::buttons(ui, f, Some(target));
                }
            }
            egui::CollapsingHeader::new(RichText::new("Why this matters").size(size))
                .id_salt("risk")
                .show(ui, |ui| {
                    ui.label(crate::analysis::risk_note(&f.category));
                    if !manual && !f.handled && !f.action.is_empty() {
                        ui.label(&f.action);
                    }
                });
        });
    ui.add_space(12.0);
    request
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_large_cards_fit_a_narrow_panel() {
        let ctx = egui::Context::default();
        ctx.memory_mut(|m| m.set_everything_is_visible(true));
        let mut output = ctx.run_ui(Default::default(), |ui| {
            ui.set_width(350.0);
            for fix in [String::new(), crate::fix::Fix::Downloads.to_json()] {
                let f = FindingView {
                    targets: vec![crate::guide::Target {
                        browser: "Firefox".into(),
                        name: "Work".into(),
                        key: "Firefox/example.default".into(),
                    }],
                    severity: "high".into(),
                    category: "Extension reach".into(),
                    title: "Long extension name and permissions across multiple websites".into(),
                    detail: "x".repeat(110),
                    action: "Review access".into(),
                    fix,
                    subject: String::new(),
                    handled: false,
                    count: 1,
                };
                ui.push_id(&f.fix, |ui| {
                    assert!(show(ui, &f, 23.0, egui::Color32::RED).is_none());
                    assert!(ui.min_rect().width() <= 351.0, "{:?}", ui.min_rect());
                });
            }
        });
        output.textures_delta.clear();
    }
}
