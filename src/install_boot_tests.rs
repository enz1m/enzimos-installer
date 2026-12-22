// SPDX-License-Identifier: MIT
//! Pure negative controls for boot intent, source identity and authorization bindings.
use crate::package_job as job;
use serde_json::{Value, json};
pub(crate) fn request() -> Value {
    json!({"schema":3,"id":"1".repeat(32),"boot_id":"12345678-1234-1234-1234-123456789abc","operation":job::BOOT,"target":"/mnt/enzimos",
        "media_manifest_sha256":"a".repeat(64),"selected":["a-1-x86_64.pkg.tar.zst"],"target_mount":123,"target_inode":[1,2,0,0,16877],
        "caller":{"pid":123,"start_ticks":456,"executable_sha256":"b".repeat(64)},
        "configuration":{"filesystem_uuid":"11111111-1111-4111-8111-111111111111","esp_uuid":"1234-ABCD","luks_uuid":null,"answers":{"path":"/run/installer/answers","mount":456,"inode":[1,2,128,1,2,3,4,33152,0,0,1]}},
        "boot":{"security":{"firmware":{"uefi":false,"capable":false,"enabled":false,"setup_mode":false},"owner":null},
            "disk":{"path":"/dev/vda","mount":123,"inode":[1,2,0,1,0,2,0,25008,0,6,1],
                "block":{"major":252,"minor":0,"device_inode":2,"device_filesystem":1,"disk_sequence":123,"bytes":10737418240u64,"read_only":false},
                "graph":{"nodes":[{"device":[252,0],"path":"/sys/devices/pci0000:00/virtio0/block/vda","dependencies":[],"disk_sequence":123}],"leaves":[[252,0]]}}}})
}
#[test]
fn boot_request_preserves_wire_roles_and_refuses_disk_or_security_identity_substitution() {
    let good = request();
    job::request(&good).unwrap();
    for (pointer, value) in [
        ("/schema", json!(2)),
        ("/operation", json!(job::SYSTEM)),
        ("/boot/disk/inode/7", json!(33152)),
        ("/boot/disk/block/disk_sequence", json!(124)),
        ("/boot/disk/graph/leaves", json!([[252, 1]])),
        ("/boot/disk/mount", json!(0)),
        ("/boot/security/firmware/enabled", json!(true)),
        ("/boot/security/firmware/uefi", json!("true")),
    ] {
        let mut bad = good.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(job::request(&bad).is_err(), "{pointer}");
    }
    let mut bad = good;
    bad["boot"]["security"]["private_key"] = json!("refused");
    assert!(job::request(&bad).is_err());
}
#[test]
fn staged_enrolled_owner_authority_requires_private_single_link_material_and_exact_public_bindings()
{
    let mut security = json!({"firmware":{"uefi":true,"capable":true,"enabled":true,"setup_mode":false},"owner":{"directory":{"mount":123,"inode":[1,2,0,0,16832]},"files":{"owner.key":[1,2,128,1,0,2,0,33152,0,0,1],"owner.crt":[1,3,128,1,0,2,0,33188,0,0,1],"owner.cer":[1,4,128,1,0,2,0,33188,0,0,1]},"certificate_sha256":"a".repeat(64),"enrolled_db_sha256":"b".repeat(64)}});
    crate::boot_security_source::validate(&security).unwrap();
    for (pointer, value) in [
        ("/owner/files/owner.key/7", json!(33188)),
        ("/owner/files/owner.key/10", json!(2)),
        ("/owner/files/owner.crt/8", json!(1000)),
        ("/owner/directory/mount", json!(0)),
        ("/owner/enrolled_db_sha256", json!("wrong")),
        ("/firmware/enabled", json!(false)),
    ] {
        let mut bad = security.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(
            crate::boot_security_source::validate(&bad).is_err(),
            "{pointer}"
        );
    }
    security["owner"]["key_bytes"] = json!("refused");
    assert!(crate::boot_security_source::validate(&security).is_err());
}
