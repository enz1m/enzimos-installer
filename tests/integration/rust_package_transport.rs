// SPDX-License-Identifier: MIT
use enzimos_installer::{package_body, package_client, package_handoff};
use enzimos_platform::fd_packet::{Credentials, Packet};
use serde_json::json;
use std::os::unix::fs::MetadataExt;
use std::{
    os::fd::{AsFd, AsRawFd},
    time::Duration,
};
const ID: &str = "11111111111111111111111111111111";
#[test]
fn package_frames_bind_kernel_sender_and_distinct_original_descriptors() {
    let root = Credentials {
        pid: 123,
        uid: 0,
        gid: 0,
    };
    let frame =
        json!({"schema":1,"id":ID,"request_sha256":"a".repeat(64),"original_fds":[3,4,5,6,7,8]});
    assert_eq!(
        package_handoff::frame(&frame, &root, ID).unwrap(),
        vec![3, 4, 5, 6, 7, 8]
    );
    for sender in [
        Credentials {
            pid: 123,
            uid: 1000,
            gid: 0,
        },
        Credentials {
            pid: 123,
            uid: 0,
            gid: 1000,
        },
    ] {
        assert!(package_handoff::frame(&frame, &sender, ID).is_err());
    }
    let mut duplicate = frame;
    duplicate["original_fds"] = json!([3, 4, 5, 6, 7, 7]);
    assert!(package_handoff::frame(&duplicate, &root, ID).is_err());
    let checkpoint =
        json!({"schema":2,"id":ID,"kind":"checkpoint","journal_sha256":"b".repeat(64)});
    assert!(package_client::notification(&checkpoint, &root, ID, 123).is_ok());
    assert!(package_client::notification(&checkpoint, &root, ID, 124).is_err());
    let mut obsolete = checkpoint.clone();
    obsolete["schema"] = json!(1);
    assert!(package_client::notification(&obsolete, &root, ID, 123).is_err());
    let mut heartbeat = checkpoint;
    heartbeat["kind"] = json!("heartbeat");
    assert!(package_client::notification(&heartbeat, &root, ID, 123).is_err());
    heartbeat["journal_sha256"] = json!(null);
    assert!(package_client::notification(&heartbeat, &root, ID, 123).is_ok());
}
#[test]
#[allow(unsafe_code, reason = "Linux syscall ABI (fstat).")]
fn real_unprivileged_handoff_refusal_closes_every_supplied_descriptor() {
    let (sender, receiver) = Packet::pair().unwrap();
    let file = tempfile::tempfile().unwrap();
    sender
        .send(b"{}", &[file.as_fd()], Duration::from_secs(1))
        .unwrap();
    let message = receiver.receive(32, 1, Duration::from_secs(1)).unwrap();
    let descriptor = message.files[0].as_raw_fd();
    let original = file.metadata().unwrap();
    assert!(package_handoff::Received::inspect(message, ID, &"a".repeat(32)).is_err());
    let mut current: libc::stat = unsafe { std::mem::zeroed() };
    let observed = unsafe { libc::fstat(descriptor, &mut current) };
    assert!(observed == -1 || (current.st_dev, current.st_ino) != (original.dev(), original.ino()));
}
#[test]
fn offline_command_and_database_identity_refuse_fetches_flag_injection_and_ambiguous_records() {
    let args = package_body::arguments(&["a-1-x86_64.pkg.tar.zst".into()]).unwrap();
    assert!(args.contains(&"-U".into()));
    assert!(args.contains(&"--".into()));
    assert!(
        !args
            .iter()
            .any(|arg| arg == "-Syu" || arg.starts_with("https:"))
    );
    assert!(package_body::arguments(&["--config=evil.pkg.tar.zst".into()]).is_err());
    assert_eq!(
        package_body::installed_identity(b"%NAME%\na\n\n%VERSION%\n1\n\n").unwrap(),
        ("a".into(), "1".into())
    );
    for record in [
        b"%\nx\n".as_slice(),
        b"%NAME%\na\nb\n\n%VERSION%\n1\n\n",
        b"%NAME%\na\n\n%NAME%\nb\n\n%VERSION%\n1\n\n",
    ] {
        assert!(package_body::installed_identity(record).is_err());
    }
    assert!(package_body::output_clean(
        b"transaction completed without errors"
    ));
    assert!(!package_body::output_clean(
        b"error: command failed to execute correctly"
    ));
    assert!(!package_body::output_clean(b"mkinitcpio: ERROR: failed"));
    let hooks = args.iter().position(|arg| arg == "--hookdir").unwrap();
    assert_eq!(args[hooks + 1], "@fd-dir:3");
}
