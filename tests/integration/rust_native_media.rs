// SPDX-License-Identifier: MIT
use enzimos_installer::native_media;
use serde_json::{Value, json};
use std::collections::BTreeMap;
fn manifest() -> Value {
    json!({"development_artifact":true,"release_authorized":false,
        "native_policy":{"release":24,"sha256":"a".repeat(64)},"backend":null,"update_client":null,
        "mcp_center":null,"activity_service":null,"native_apps":{},"ai_runtime":null})
}
fn members() -> BTreeMap<String, String> {
    BTreeMap::from([("native-policy.pkg.tar.zst".into(), "a".repeat(64))])
}
#[test]
fn local_packages_require_exact_declared_hash_name_and_version_before_signing() {
    let body = manifest();
    let files = members();
    let plan = native_media::plan(&body, &files).unwrap();
    assert_eq!(plan.len(), 1);
    assert!(
        native_media::identity(
            &plan[0],
            &json!({"name":"enzimos-native-policy","version":"0.1.0-24"})
        )
        .is_ok()
    );
    for identity in [
        json!({"name":"systemd","version":"0.1.0-24"}),
        json!({"name":"enzimos-native-policy","version":"0.1.0-23"}),
    ] {
        assert!(native_media::identity(&plan[0], &identity).is_err());
    }
    let mut extra = files.clone();
    extra.insert("remote-access.pkg.tar.zst".into(), "b".repeat(64));
    assert!(native_media::plan(&body, &extra).is_err());
    for (key, value) in [
        ("release_authorized", json!(true)),
        ("development_artifact", json!(false)),
    ] {
        let mut wrong = body.clone();
        wrong[key] = value;
        assert!(native_media::plan(&wrong, &files).is_err());
    }
    let mut stale = body;
    stale["native_policy"]["sha256"] = json!("b".repeat(64));
    assert!(native_media::plan(&stale, &files).is_err());
}
#[test]
fn native_application_registry_rejects_unknown_components_and_undeclared_payloads() {
    let mut body = manifest();
    let mut files = members();
    body["native_apps"]["remote-access"] = json!({"package_name":"enzimos-remote-access","version":"0.1.0",
        "release":28,"sha256":"b".repeat(64),"revision":"owned","profile":null});
    files.insert("remote-access.pkg.tar.zst".into(), "b".repeat(64));
    assert_eq!(native_media::plan(&body, &files).unwrap().len(), 2);
    let mut wrong = body.clone();
    wrong["native_apps"]["remote-access"]["package_name"] = json!("enzim-store");
    assert!(native_media::plan(&wrong, &files).is_err());
    let mut unknown = body.clone();
    unknown["native_apps"]["unknown"] = unknown["native_apps"]["remote-access"].clone();
    assert!(native_media::plan(&unknown, &files).is_err());
    body["native_apps"]["remote-access"]["developer_descriptor"] =
        json!({"package_payloads_shipped":false});
    assert!(native_media::plan(&body, &files).is_err());
}
