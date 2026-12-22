// SPDX-License-Identifier: MIT
use enzimos_installer::{package_handoff, package_job as job};
use enzimos_platform::{fd_packet::Credentials, json as encoding};
use serde_json::{Value, json};
fn request() -> Value {
    json!({"schema":2,"id":"1".repeat(32),"boot_id":"12345678-1234-1234-1234-123456789abc","operation":job::SYSTEM,"target":"/mnt/enzimos",
        "media_manifest_sha256":"a".repeat(64),"selected":["a-1-x86_64.pkg.tar.zst"],"target_mount":123,"target_inode":[1,2,0,0,16877],
        "caller":{"pid":123,"start_ticks":456,"executable_sha256":"b".repeat(64)},
        "configuration":{"filesystem_uuid":"11111111-1111-4111-8111-111111111111","esp_uuid":"1234-ABCD","luks_uuid":null,
            "answers":{"path":"/run/installer/answers","mount":456,"inode":[1,2,128,1,2,3,4,33152,0,0,1]}}})
}
#[test]
fn system_wire_requires_exact_version_and_private_answer_inode_without_secrets() {
    let good = request();
    job::request(&good).unwrap();
    for (key, value) in [("schema", json!(1)), ("operation", json!(job::OFFLINE))] {
        let mut wrong = good.clone();
        wrong[key] = value;
        assert!(job::request(&wrong).is_err());
    }
    for (index, value) in [
        (7, json!(33188)),
        (8, json!(1000)),
        (9, json!(1000)),
        (10, json!(2)),
    ] {
        let mut wrong = good.clone();
        wrong["configuration"]["answers"]["inode"][index] = value;
        assert!(job::request(&wrong).is_err());
    }
    let mut wrong = good.clone();
    wrong["configuration"]["password"] = json!("never accepted");
    assert!(job::request(&wrong).is_err());
    let sender = Credentials {
        pid: 123,
        uid: 0,
        gid: 0,
    };
    let frame = json!({"schema":2,"id":good["id"],"request_sha256":encoding::fingerprint(&good).unwrap(),"original_fds":[3,4,5,6,7,8,9]});
    package_handoff::frame(&frame, &sender, good["id"].as_str().unwrap()).unwrap();
    let mut wrong = frame.clone();
    wrong["schema"] = json!(1);
    assert!(package_handoff::frame(&wrong, &sender, good["id"].as_str().unwrap()).is_err());
    let mut wrong = frame;
    wrong["original_fds"][6] = json!(3);
    assert!(package_handoff::frame(&wrong, &sender, good["id"].as_str().unwrap()).is_err());
}
