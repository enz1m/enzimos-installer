// SPDX-License-Identifier: MIT
use enzimos_installer::desktop_policy as policy;
#[test]
fn preserves_vendor_authentication_admin_keyring_and_input_method_defaults() {
    let vendor = "auth include system-login\nsession include system-login\n";
    let managed = policy::pam(vendor, "greetd").unwrap();
    assert!(managed.starts_with(vendor));
    assert_eq!(policy::pam(&managed, "greetd").unwrap(), managed);
    assert!(managed.contains("pam_succeed_if.so user = greeter"));
    let admin = format!("{vendor}auth optional pam_oo7.so\n");
    let configured = policy::pam(&admin, "greetd").unwrap();
    assert!(configured.starts_with(&admin));
    assert!(configured.contains("password include system-local-login"));
    assert_eq!(policy::pam(&configured, "greetd").unwrap(), configured);
    let custom = format!("{admin}password requisite pam_custom.so\n");
    assert_eq!(policy::pam(&custom, "greetd").unwrap(), custom);
    assert!(policy::pam("auth optional pam_permit.so\n", "greetd").is_err());
    assert!(
        policy::pam(
            &format!("{vendor}# END enzimOS desktop integration\n"),
            "greetd"
        )
        .is_err()
    );
    assert!(policy::pam(vendor, "unknown").is_err());
    let env = "export\tQT_IM_MODULE=custom\nGTK_IM_MODULE=native\n";
    let env = policy::environment(env).unwrap();
    assert!(env.contains("QT_IM_MODULE=custom"));
    assert!(!env.contains("QT_IM_MODULE=fcitx"));
    assert_eq!(policy::environment(&env).unwrap(), env);
}
