// SPDX-License-Identifier: MIT
//! The initial installer uses the same content-addressed owner UKI contract as updates.
use crate::{install_boot_files as artifacts, media_packages::Admitted, package_handoff::Received};
use enzimos_platform::{Error, Result, files, json, require};
use enzimos_policy::secure_boot;
use serde_json::{Value, json as value};
use std::{path::Path, time::Duration};
pub(crate) const LOADERS: [&str; 4] = [
    "boot/EFI/systemd/systemd-bootx64.efi",
    "boot/EFI/BOOT/BOOTX64.EFI",
    "boot/EFI/enzimos/refind_x64.efi",
    "boot/EFI/enzimos/select-entry.efi",
];
pub(crate) const SHIM_LOADER: &str = "boot/EFI/enzimos/grubx64.efi";
pub(crate) const SHIM_FILES: [(&str, &str, &str); 2] = [
    (
        "shimx64.efi.signed",
        "boot/EFI/enzimos/shimx64.efi",
        "637d7916c0b0b9cb505612f39e8c47b47894957f15a1e711b22a2ae5bbec286d",
    ),
    (
        "mmx64.efi.signed",
        "boot/EFI/enzimos/mmx64.efi",
        "3480a42892865d356a15759cb2271bfeb009d5687c153896d3983c354cd2d949",
    ),
];
pub(crate) const CERTIFICATE: &str = "boot/ENROLL_THIS_KEY.cer";

pub(crate) fn shim_member(media: &Admitted, source: &str, digest: &str) -> Result<Vec<u8>> {
    require(
        media.manifest["secure_media"]["mode"] == "shim-mok-uki",
        "machine MOK installation requires signed shim installation media",
    )?;
    let bytes = media.media.read(source, 4 * 1024 * 1024)?;
    require(
        json::sha256(&bytes) == digest,
        "unreviewed installed shim payload",
    )?;
    Ok(bytes)
}

pub(crate) fn prepare(context: &Received, media: &Admitted, options: &str) -> Result<Vec<String>> {
    let source = context
        .answers
        .as_ref()
        .ok_or_else(|| Error("boot original answers absent".into()))?;
    source.boot_security.install(&context.target)?;
    let owner = files::directory_relative(
        &context.target,
        Path::new("var/lib/enzimos-control/secure-boot"),
        Some(0),
    )?;
    let certificate = files::read_file(
        &files::open_relative(&owner, Path::new("owner.crt"))?,
        16384,
        Some(0),
        true,
    )?;
    let mut names = Vec::new();
    let mut loaders = LOADERS.to_vec();
    if source.boot_security.uses_shim() {
        files::atomic_relative(
            &owner,
            Path::new(secure_boot::MOK_PREPARE),
            b"1\n",
            0o600,
            Some(0),
            false,
            2,
        )?;
        let efi =
            files::directory_relative(&context.target, Path::new("boot/EFI/enzimos"), Some(0))?;
        for (input, destination, hash) in SHIM_FILES {
            files::atomic_relative(
                &efi,
                Path::new(Path::new(destination).file_name().unwrap()),
                &shim_member(media, input, hash)?,
                files::public_file_mode(&efi)?,
                Some(0),
                false,
                4 * 1024 * 1024,
            )?;
            require(
                artifacts::measure(&context.target, destination)?["sha256"] == hash,
                "installed shim readback differs",
            )?;
            names.push(destination.into());
        }
        let certificate = files::read_file(
            &files::open_relative(&owner, Path::new("owner.cer"))?,
            16384,
            Some(0),
            true,
        )?;
        require(
            artifacts::measure(&context.target, CERTIFICATE)?["sha256"]
                == json::sha256(&certificate),
            "ESP enrollment certificate differs from installed owner credentials",
        )?;
        names.push(CERTIFICATE.into());
        let boot = crate::install_boot_sources::Source::open(
            &context.target,
            Path::new("usr/lib/systemd/boot/efi/systemd-bootx64.efi"),
            16 * 1024 * 1024,
        )?;
        artifacts::copy(&context.target, &boot, SHIM_LOADER, false)?;
        loaders.push(SHIM_LOADER);
    }
    let mut loader_receipts = serde_json::Map::new();
    for name in loaders {
        context.recheck()?;
        let before = artifacts::measure(&context.target, name)?;
        let absolute = format!("/{name}");
        eprintln!("==> signing Secure Boot loader {absolute}");
        crate::install_config_tools::run_timeout(
            context,
            media,
            "/usr/lib/enzimos-native/enzimos-policy",
            &["secure-boot", "sign", "--source", &absolute],
            &[],
            Duration::from_secs(600),
        )?;
        let after = artifacts::measure(&context.target, name)?;
        loader_receipts.insert(
            name.strip_prefix("boot/").unwrap().into(),
            value!({"source":before["sha256"],"signed":after["sha256"]}),
        );
        names.push(name.into());
    }
    artifacts::text(
        &context.target,
        "var/lib/enzimos-control/secure-boot/loaders.json",
        &json::canonical(&Value::Object(loader_receipts))?,
        false,
    )?;
    names.push("var/lib/enzimos-control/secure-boot/loaders.json".into());
    let directory = files::ensure_directory_relative(
        &context.target,
        Path::new("boot/enzimos/secure-boot"),
        0o755,
        0,
    )?;
    let boot = files::directory_relative(&context.target, Path::new("boot"), Some(0))?;
    use std::os::fd::AsFd;
    require(
        enzimos_platform::mount_identity::id(directory.as_fd(), true)?
            == enzimos_platform::mount_identity::id(boot.as_fd(), true)?,
        "initial owner UKI destination cannot cross another mount",
    )?;
    for flavor in ["linux", "linux-lts"] {
        let kernel = artifacts::measure(&context.target, &format!("boot/vmlinuz-{flavor}"))?;
        let initrd = artifacts::measure(&context.target, &format!("boot/initramfs-{flavor}.img"))?;
        let digest = enzimos_policy::signed_entry::digest(
            kernel["sha256"].as_str().unwrap(),
            initrd["sha256"].as_str().unwrap(),
            options,
            &json::sha256(&certificate),
        )?;
        let relative = format!("/enzimos/secure-boot/{digest}.efi");
        let destination = format!("/boot{relative}");
        let linux = format!("/boot/vmlinuz-{flavor}");
        let ramdisk = format!("/boot/initramfs-{flavor}.img");
        eprintln!("==> building and signing the {flavor} boot image");
        crate::install_config_tools::run_timeout(
            context,
            media,
            "/usr/lib/enzimos-native/enzimos-policy",
            &[
                "secure-boot",
                "build-uki",
                "--kernel",
                &linux,
                "--initrd",
                &ramdisk,
                "--options",
                options,
                "--destination",
                &destination,
            ],
            &[],
            Duration::from_secs(900),
        )?;
        let output_name = format!("boot{relative}");
        let uki = files::read_file(
            &files::open_relative(
                &files::directory_relative(
                    &context.target,
                    Path::new("boot/enzimos/secure-boot"),
                    Some(0),
                )?,
                Path::new(&format!("{digest}.efi")),
            )?,
            128 * 1024 * 1024,
            Some(0),
            true,
        )?;
        enzimos_policy::secure_artifacts::verify_payload(
            &uki,
            kernel["sha256"].as_str().unwrap(),
            initrd["sha256"].as_str().unwrap(),
            options,
        )?;
        let name = format!("boot/loader/entries/{flavor}.conf");
        let entries =
            files::directory_relative(&context.target, Path::new("boot/loader/entries"), Some(0))?;
        let text = String::from_utf8(files::read_file(
            &files::open_relative(&entries, Path::new(&format!("{flavor}.conf")))?,
            65536,
            Some(0),
            true,
        )?)
        .map_err(|_| Error("initial signed entry encoding".into()))?;
        let rendered = enzimos_policy::signed_entry::rewrite(&text, &relative)?;
        artifacts::text(&context.target, &name, rendered.as_bytes(), true)?;
        names.push(output_name);
    }
    // The selected entries and every authenticated image precede policy activation.
    let mode = if source.boot_security.uses_shim() {
        std::fs::remove_file(
            Path::new("/mnt/enzimos/var/lib/enzimos-control/secure-boot")
                .join(secure_boot::MOK_PREPARE),
        )?;
        owner.sync_all()?;
        "shim-mok-uki"
    } else {
        "owner-uki"
    };
    artifacts::text(
        &context.target,
        "var/lib/enzimos-control/secure-boot/config.json",
        &json::canonical(&value!({"schema":1,"mode":mode}))?,
        false,
    )?;
    names.push("var/lib/enzimos-control/secure-boot/config.json".into());
    crate::install_config_tools::run(
        context,
        media,
        "/usr/bin/systemctl",
        &["--root", "/", "mask", "systemd-boot-update.service"],
        &[],
    )?;
    context.recheck()?;
    require(
        source.boot_security.receipt()? == context.request["boot"]["security"],
        "original signing authority changed before initial publication",
    )?;
    Ok(names)
}
