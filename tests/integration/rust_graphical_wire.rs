// SPDX-License-Identifier: MIT

#[test]
fn graphical_completion_refuses_incomplete_or_automatic_finish_outcomes() {
    use enzimos_installer::install_ui::{Stage, stage_line, validate_completion};
    let completed = serde_json::json!({
        "schema":1,"status":"bootable-base-prepared",
        "package_journal":{"phase":"complete","exit_code":0},
        "finish_requested":false,"finish_receipt":null
    });
    validate_completion(&completed).unwrap();
    let clean = enzimos_installer::install_ui::completion_state(&completed, true).unwrap();
    assert_eq!(clean["status"], "installed");
    let incomplete = enzimos_installer::install_ui::completion_state(&completed, false).unwrap();
    assert_eq!(incomplete["status"], "installed-cleanup-incomplete");
    assert_eq!(incomplete["installation_completed"], true);
    assert_eq!(incomplete["reinstall_required"], false);
    assert_eq!(incomplete["answers_retired"], false);
    let mut attempts = 0;
    let notice = enzimos_installer::install_ui::finalize_notice(
        &completed,
        "ENZIMOS_INSTALL_PASS fixture",
        || {
            attempts += 1;
            Err(enzimos_platform::Error("fixture cleanup I/O error".into()))
        },
    )
    .unwrap();
    assert_eq!(attempts, 2);
    assert!(
        notice.starts_with("ENZIMOS_INSTALL_CLEANUP_INCOMPLETE ")
            && !notice.contains("ENZIMOS_INSTALL_PASS")
    );
    assert_eq!(
        enzimos_installer::install_ui::finalize_notice(
            &completed,
            "ENZIMOS_INSTALL_PASS fixture",
            || Ok(())
        )
        .unwrap(),
        "ENZIMOS_INSTALL_PASS fixture"
    );

    for (path, value) in [
        (vec!["schema"], serde_json::json!(2)),
        (vec!["status"], serde_json::json!("pending")),
        (
            vec!["package_journal", "phase"],
            serde_json::json!("uncertain"),
        ),
        (vec!["package_journal", "exit_code"], serde_json::json!(1)),
        (vec!["finish_requested"], serde_json::json!(true)),
        (
            vec!["finish_receipt"],
            serde_json::json!({"phase":"accepted"}),
        ),
    ] {
        let mut altered = completed.clone();
        let mut member = &mut altered;
        for key in path {
            member = &mut member[key];
        }
        *member = value;
        assert!(validate_completion(&altered).is_err());
    }
    assert!(validate_completion(&serde_json::json!({})).is_err());
    assert!(stage_line(Stage::Disk).starts_with("==> "));
    assert!(stage_line(Stage::Disk).contains("creating the enzimOS layout"));
    assert!(stage_line(Stage::Packages).contains("installing the offline package set"));
}
