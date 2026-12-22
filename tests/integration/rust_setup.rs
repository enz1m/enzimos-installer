// SPDX-License-Identifier: MIT
use enzimos_installer::setup;
use serde_json::json;
#[test]
fn disk_erase_guard_refuses_every_active_descendant_without_opening_devices() {
    let mut v = json!({"blockdevices":[{"type":"disk","mountpoints":[null],"children":[{"type":"part","mountpoints":[null]}]}]});
    setup::unused_inventory(&v).unwrap();
    v["blockdevices"][0]["children"][0]["mountpoints"] = json!(["/"]);
    assert!(setup::unused_inventory(&v).is_err());
    v["blockdevices"][0]["children"][0]["mountpoints"] = json!([null]);
    v["blockdevices"][0]["children"][0]["type"] = json!("crypt");
    assert!(setup::unused_inventory(&v).is_err());
    assert!(setup::unused_inventory(&json!({"blockdevices":[]})).is_err());
}
