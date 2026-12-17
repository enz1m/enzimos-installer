// SPDX-License-Identifier: MIT
//! The kiosk compositor floats and sizes only windows whose class matches its rule.

const CONFIG: &str = include_str!("../../live/installer-hyprland.lua");
const APP_ID: &str = "dev.enzim.Installer";

fn class_patterns() -> Vec<&'static str> {
    CONFIG
        .split("class = \"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect()
}

#[test]
fn installer_window_rules_match_the_installer_app_id() {
    let patterns = class_patterns();
    assert_eq!(patterns.len(), 2, "startup rule and per-output size rule");
    for pattern in patterns {
        let literal = pattern
            .strip_prefix('^')
            .and_then(|p| p.strip_suffix('$'))
            .map(|p| p.replace("[.]", "."))
            .expect("anchored class pattern");
        assert_eq!(
            literal, APP_ID,
            "a rule for another class leaves the installer tiled full screen"
        );
    }
}

#[test]
fn installer_window_floats_centered() {
    for rule in CONFIG.split("hl.window_rule(").skip(1) {
        let rule = rule.split(')').next().unwrap_or_default();
        for field in ["float = true", "center = true", "size = "] {
            assert!(rule.contains(field), "installer window rule lacks {field}");
        }
    }
}
