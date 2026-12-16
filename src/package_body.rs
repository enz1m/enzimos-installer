// SPDX-License-Identifier: MIT
//! Initial Arch installation from the admitted read-only pool, with no sync/fetch.
use crate::{media_packages::Admitted, package_handoff::Received, package_job};
use enzimos_platform::{Error, Result, files, json, memfile, mount_identity, process, require};
use enzimos_policy::authority;
use serde_json::{Value, json as value};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::File,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::{MetadataExt, symlink},
    },
    path::Path,
    time::Duration,
};

const EXTRACTION: &str = ".enzimos-system-image";

#[allow(
    unsafe_code,
    reason = "Linux renameat2 preserves the inode and refuses an occupied path."
)]
fn move_image_children(source: &File, target: &File, prefix: &Path, mount: u64) -> Result<()> {
    let owner = target.metadata()?.uid();
    require(
        mount_identity::id(source.as_fd(), true)? == mount
            && mount_identity::id(target.as_fd(), true)? == mount,
        "system image staging or destination crossed the retained target mount",
    )?;
    let source_path = format!("/proc/self/fd/{}", source.as_raw_fd());
    for name in files::directory_names(source, 256)? {
        let path = prefix.join(&name);
        if matches!(
            path.to_str(),
            Some("etc" | "etc/pacman.d" | "var" | "var/lib" | "var/lib/libvirt")
        ) {
            // These directories already hold the installer's protected subvolume mounts.
            let child = files::directory_relative(source, Path::new(&name), Some(owner))?;
            let destination = files::directory_relative(target, Path::new(&name), Some(owner))?;
            move_image_children(&child, &destination, &path, mount)?;
            std::fs::remove_dir(Path::new(&source_path).join(name))?;
        } else {
            let name = CString::new(name.as_encoded_bytes())
                .map_err(|_| Error("invalid system image member name".into()))?;
            let result = unsafe {
                libc::renameat2(
                    source.as_raw_fd(),
                    name.as_ptr(),
                    target.as_raw_fd(),
                    name.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if result != 0 {
                return Err(Error(format!(
                    "publish system image member {}: {}",
                    path.display(),
                    std::io::Error::last_os_error(),
                )));
            }
        }
    }
    Ok(())
}

/// Extract the image's part below `target` (such as `/var/log`) into its own
/// mounted data subvolume. Staging inside that subvolume keeps the final
/// renames on one mount.
fn extract_into_data_mount(
    root: &File,
    image: &crate::media_packages::SystemImage,
    media: &Admitted,
    target: &str,
) -> Result<()> {
    let relative = target.trim_start_matches('/');
    let destination = files::directory_relative(root, Path::new(relative), Some(0))?;
    let mount = mount_identity::id(destination.as_fd(), true)?;
    require(
        mount != mount_identity::id(root.as_fd(), true)?,
        "data subvolume is not mounted",
    )?;
    let staging = files::create_directory_relative(&destination, Path::new(EXTRACTION), 0o700, 0)?;
    let output = process::run_pinned(
        "/usr/bin/unsquashfs",
        media.images.get("/usr/bin/unsquashfs")?,
        &[
            "-processors",
            "2",
            "-no-progress",
            "-quiet",
            "-strict-errors",
            "-force",
            "-dest",
            "@fd-dir:0",
            "@fd:1",
            relative,
        ],
        &[],
        Duration::from_secs(600),
        8 * 1024 * 1024,
        &[staging.as_fd(), image.source.as_fd()],
    )?;
    require(
        output.status.success(),
        &format!(
            "system image extraction into {target} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    )?;
    // An image without this path leaves the staging directory empty. The
    // image's own directory there can be world-writable (/var/tmp is 1777);
    // the staging directory above it is private to the installer.
    if let Some(extracted) =
        files::optional_directory_relative(&staging, Path::new(relative), None)?
    {
        move_image_children(&extracted, &destination, Path::new(relative), mount)?;
    }
    remove_empty_tree(&destination, &staging, relative)?;
    destination.sync_all()?;
    Ok(())
}

/// Remove the now empty staging directories along `relative`, then the
/// staging directory itself from `destination`.
fn remove_empty_tree(destination: &File, staging: &File, relative: &str) -> Result<()> {
    let base = format!("/proc/self/fd/{}", staging.as_raw_fd());
    let mut parts = relative.split('/').collect::<Vec<_>>();
    while !parts.is_empty() {
        match std::fs::remove_dir(Path::new(&base).join(parts.join("/"))) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        parts.pop();
    }
    std::fs::remove_dir(
        Path::new(&format!("/proc/self/fd/{}", destination.as_raw_fd())).join(EXTRACTION),
    )?;
    Ok(())
}

pub fn config() -> String {
    "[options]\nArchitecture = x86_64\nCacheDir = /run/enzimos-live/media/enzimos/packages\nLogFile = /var/log/pacman-install.log\nSigLevel = Required TrustedOnly DatabaseOptional\nLocalFileSigLevel = Required TrustedOnly\nCheckSpace\n".into()
}
pub fn arguments(selected: &[String]) -> Result<Vec<String>> {
    let bytes = format!("{}\n", selected.join("\n"));
    require(
        !selected.is_empty()
            && crate::media_manifest::package_list(bytes.as_bytes())?.len() == selected.len(),
        "offline pacman selection shape",
    )?;
    let mut args = [
        "--root",
        "@fd-dir:0",
        "--config",
        "@fd:1",
        "--gpgdir",
        "@fd-dir:2",
        "--hookdir",
        "@fd-dir:3",
        "--noconfirm",
        "--needed",
        "-U",
        "--",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    args.extend(
        selected
            .iter()
            .map(|name| format!("/run/enzimos-live/media/enzimos/packages/{name}")),
    );
    Ok(args)
}
const FATAL_MARKERS: [&[u8]; 3] = [
    b"error: command failed to execute correctly",
    b"ERROR:",
    b"error:",
];
fn fatal(line: &[u8]) -> bool {
    FATAL_MARKERS
        .iter()
        .any(|marker| line.windows(marker.len()).any(|part| part == *marker))
}
pub fn output_clean(bytes: &[u8]) -> bool {
    !fatal(bytes)
}
/// The first distinct fatal lines of a transaction, in output order, for the
/// failure summary. The full output stays in the job's retained logs.
pub fn fatal_lines(outputs: &[&[u8]]) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in outputs
        .iter()
        .flat_map(|bytes| bytes.split(|b| *b == b'\n'))
    {
        if !fatal(line) {
            continue;
        }
        let text: String = String::from_utf8_lossy(line)
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .take(200)
            .collect();
        let text = text.trim().to_owned();
        if !lines.contains(&text) {
            lines.push(text);
        }
        if lines.len() == 4 {
            break;
        }
    }
    lines.join(" | ")
}
/// Package hooks that need a running system or kernels already copied to the
/// ESP. The boot stage copies the kernels, signs external modules and builds
/// both initramfs images; the firewall reads its policy when it starts.
pub const OFFLINE_MASKED_HOOKS: [&str; 3] = [
    "60-mkinitcpio-remove.hook",
    "90-mkinitcpio-install.hook",
    "90-enzimos-remote-firewall.hook",
];
pub(crate) fn offline_hooks(directory: &Path) -> Result<File> {
    let hooks = files::create_directory(directory, 0o700, 0)?;
    for name in OFFLINE_MASKED_HOOKS {
        symlink("/dev/null", directory.join(name))?;
    }
    Ok(hooks)
}
pub fn bootstrap_arguments(selected: &[String], pacman: &str) -> Result<Vec<String>> {
    let mut args = arguments(selected)?;
    let position = selected
        .iter()
        .position(|name| name == pacman)
        .ok_or_else(|| Error("verified pacman package missing from selected cohort".into()))?;
    // libalpm visits targets in order and installs their dependencies first.
    // An empty target needs pacman's vercmp before unrelated install scripts;
    // moving this admitted archive changes neither selection nor authorization.
    let first_package = args.len() - selected.len();
    let archive = args.remove(first_package + position);
    args.insert(first_package, archive);
    Ok(args)
}
fn fields(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>> {
    Ok(enzimos_platform::alpm_sections::parse(bytes)?
        .into_iter()
        .map(|(key, values)| {
            (
                key.to_owned(),
                values.into_iter().map(str::to_owned).collect(),
            )
        })
        .collect())
}
pub fn installed_identity(bytes: &[u8]) -> Result<(String, String)> {
    let row = fields(bytes)?;
    let one = |key| -> Result<&str> {
        Ok(row
            .get(key)
            .filter(|values| values.len() == 1)
            .ok_or_else(|| Error("installed package identity section count".into()))?[0]
            .as_str())
    };
    let (name, version) = (one("%NAME%")?, one("%VERSION%")?);
    enzimos_policy::package_archive::metadata(&format!(
        "pkgname = {name}\npkgver = {version}\narch = any\n"
    ))?;
    Ok((name.into(), version.into()))
}
pub fn database(target: &File, expected: &BTreeMap<String, String>) -> Result<()> {
    let mut seen = BTreeMap::new();
    let directory = files::directory_relative(target, Path::new("var/lib/pacman/local"), Some(0))?;
    let root = format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(&directory)
    );
    // The retained target is checked by the supervisor around this read. Each
    // entry is reopened by descriptor without following database symlinks.
    for (index, entry) in std::fs::read_dir(&root)?.enumerate() {
        require(index < 2048, "installed package database count bound")?;
        let name = entry?.file_name();
        if name == "ALPM_DB_VERSION" {
            continue;
        }
        let desc = files::open_relative(&directory, Path::new(&name).join("desc").as_path())?;
        let (package, version) =
            installed_identity(&files::read_file(&desc, 512 * 1024, Some(0), true)?)?;
        require(
            name.to_str()
                .and_then(|name| name.strip_prefix(&format!("{package}-")))
                .is_some_and(|container| {
                    enzimos_policy::package_archive::version_matches(container, &version)
                })
                && expected
                    .get(&package)
                    .is_some_and(|wanted| wanted == &version)
                && seen.insert(package, version).is_none(),
            "installed package database differs from exact selected cohort or directory identity",
        )?;
    }
    require(
        &seen == expected,
        "installed package database lacks selected packages",
    )
}
pub fn install(context: &Received, media: &Admitted) -> Result<Value> {
    context.recheck()?;
    media.recheck()?;
    require(
        media.selected
            == context.request["selected"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
            && media.media.manifest_sha256 == context.request["media_manifest_sha256"],
        "pacman body media binding differs",
    )?;
    let root = Path::new("/mnt/enzimos");
    let authority = crate::install_authority::Fresh::observe(&context.target)?;
    authority.empty()?;
    require(
        !root.join("var/lib/pacman/local").exists(),
        "initial package database must be empty; no adoption or replay",
    )?;
    if let Some(image) = &media.system_image {
        // unsquashfs temporarily changes its destination mode, which is part
        // of the supervised mount identity. Move the extracted children in-place.
        let staging =
            files::create_directory_relative(&context.target, Path::new(EXTRACTION), 0o700, 0)?;
        let extraction = std::time::Instant::now();
        let output = process::run_pinned(
            "/usr/bin/unsquashfs",
            media.images.get("/usr/bin/unsquashfs")?,
            &[
                "-processors",
                "4",
                "-no-progress",
                "-quiet",
                "-strict-errors",
                "-force",
                "-dest",
                "@fd-dir:0",
                "-excludes",
                "@fd:1",
                "boot",
                "dev",
                "etc/pacman.d/gnupg",
                "home",
                "proc",
                "run",
                "swap",
                "sys",
                "var/lib/enzimos-control",
                // Each data subvolume gets its part of the image below.
                "var/tmp",
                "var/cache",
                "var/log",
                "var/lib/libvirt/images",
                "var/lib/machines",
                "var/lib/docker",
                "var/lib/containers",
            ],
            &[],
            Duration::from_secs(package_job::RUNTIME_SECONDS - 60),
            8 * 1024 * 1024,
            &[staging.as_fd(), image.source.as_fd()],
        )?;
        require(
            output.status.success(),
            &format!(
                "shared system image extraction failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
        )?;
        eprintln!(
            "Installer timing: system image unpack {} ms",
            extraction.elapsed().as_millis()
        );
        context.recheck()?;
        media.recheck()?;
        let publication = std::time::Instant::now();
        move_image_children(
            &staging,
            &context.target,
            Path::new(""),
            mount_identity::id(context.target.as_fd(), true)?,
        )?;
        std::fs::remove_dir(root.join(EXTRACTION))?;
        for (_, target) in crate::system_config::DATA_SUBVOLUMES {
            context.recheck()?;
            media.recheck()?;
            extract_into_data_mount(&context.target, image, media, target)?;
        }
        eprintln!(
            "Installer timing: system image move {} ms",
            publication.elapsed().as_millis()
        );
        context.recheck()?;
        authority.empty()?;
        database(&context.target, &image.inventory)?;
        let esp = files::directory_relative(&context.target, Path::new("boot"), Some(0))?;
        let mode = files::public_file_mode(&esp)?;
        let unsquashfs = media.images.get("/usr/bin/unsquashfs")?;
        for member in ["boot/amd-ucode.img", "boot/intel-ucode.img"] {
            let bytes = process::run_pinned(
                "/usr/bin/unsquashfs",
                unsquashfs,
                &["-processors", "2", "-cat", "@fd:0", member],
                &[],
                Duration::from_secs(30),
                32 * 1024 * 1024,
                &[image.source.as_fd()],
            )?;
            require(
                bytes.status.success() && !bytes.stdout.is_empty(),
                "shared image microcode extraction failed",
            )?;
            let name = Path::new(Path::new(member).file_name().unwrap());
            files::atomic_relative(
                &esp,
                name,
                &bytes.stdout,
                mode,
                Some(0),
                false,
                32 * 1024 * 1024,
            )?;
        }
        if media.selected.is_empty() {
            return result(context, media, &image.inventory);
        }
    } else {
        for path in ["var/lib/pacman", "etc/tmpfiles.d"] {
            files::ensure_directory(&root.join(path), 0o755, 0)?;
        }
        require(
            std::fs::read_dir(root.join("var/lib/pacman"))?
                .next()
                .is_none(),
            "initial package database must be empty; no adoption or replay",
        )?;
        for (name, body) in [
            ("portables.conf", "d /var/lib/portables 0700 root root -\n"),
            (
                "systemd-nspawn.conf",
                "d /var/lib/machines 0700 root root -\nR! /var/lib/machines/.#*\nR! /.#machine.*\n",
            ),
        ] {
            files::atomic(
                &root.join("etc/tmpfiles.d").join(name),
                body.as_bytes(),
                0o644,
                Some(0),
                false,
            )?;
        }
    }
    let work = Path::new("/run/enzimos-install-native").join(format!(
        "pacman-{}",
        context.request["id"].as_str().unwrap()
    ));
    files::create_directory(&work, 0o700, 0)?;
    let keys = work.join("keys");
    let key_directory = files::create_directory(&keys, 0o700, 0)?;
    let mut materials = media.authority.files();
    materials.insert(
        "gpg.conf".into(),
        format!("{}no-auto-check-trustdb\n", authority::CONFIG).into_bytes(),
    );
    for (name, bytes) in &materials {
        files::atomic_bounded(
            &keys.join(name),
            bytes,
            if name == "gpg.conf" { 0o644 } else { 0o600 },
            Some(0),
            false,
            8 * 1024 * 1024,
        )?;
    }
    let config = memfile::sealed("enzimos-offline-pacman", config().as_bytes())?;
    let hooks = offline_hooks(&work.join("hooks"))?;
    let image = media.images.get("/usr/bin/pacman")?;
    let pacman = media
        .packages
        .iter()
        .filter(|package| {
            package.identity["name"] == "pacman" && media.selected.contains(&package.filename)
        })
        .collect::<Vec<_>>();
    let args = if media.system_image.is_some() {
        arguments(&media.selected)?
    } else {
        require(pacman.len() == 1, "selected verified pacman identity count")?;
        bootstrap_arguments(&media.selected, &pacman[0].filename)?
    };
    context.recheck()?;
    media.recheck()?;
    let output = process::run_pinned(
        "/usr/bin/pacman",
        image,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        &[],
        Duration::from_secs(package_job::RUNTIME_SECONDS - 60),
        32 * 1024 * 1024,
        &[
            context.target.as_fd(),
            config.as_fd(),
            key_directory.as_fd(),
            hooks.as_fd(),
        ],
    )?;
    files::atomic_bounded(
        &work.join("stdout.log"),
        &output.stdout,
        0o600,
        Some(0),
        false,
        32 * 1024 * 1024,
    )?;
    files::atomic_bounded(
        &work.join("stderr.log"),
        &output.stderr,
        0o600,
        Some(0),
        false,
        32 * 1024 * 1024,
    )?;
    context.recheck()?;
    media.recheck()?;
    if !output.status.success() || !output_clean(&output.stdout) || !output_clean(&output.stderr) {
        return Err(Error(format!(
            "offline pacman or package hook failed (pacman {}): {}; unfinished attempt retained",
            output.status,
            fatal_lines(&[&output.stdout, &output.stderr]),
        )));
    }
    for (name, bytes) in &materials {
        require(
            files::read(&keys.join(name), 8 * 1024 * 1024, Some(0), true)? == *bytes,
            "offline pacman changed the approved verification authority",
        )?;
    }
    let expected = crate::native_package_body::expected(media, package_job::ARCH)?;
    database(&context.target, &expected)?;
    authority.empty()?;
    result(context, media, &expected)
}

fn result(
    context: &Received,
    media: &Admitted,
    installed: &BTreeMap<String, String>,
) -> Result<Value> {
    let sync = std::time::Instant::now();
    context.target.sync_all()?;
    eprintln!(
        "Installer timing: system root fsync {} ms",
        sync.elapsed().as_millis()
    );
    context.recheck()?;
    media.recheck()?;
    let mut body = value!({"schema":1,"operation":"initial-arch-install",
        "request_sha256":json::fingerprint(&context.request)?,"installed":installed,"exit_code":0});
    if let Some(image) = media.manifest.get("system_image") {
        body["system_image"] = image.clone();
    }
    Ok(body)
}

#[cfg(test)]
mod image_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn publication_preserves_target_directories_and_extracted_hard_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("target");
        let staging = root.join(EXTRACTION);
        for entry in [
            root.join("etc/pacman.d/gnupg"),
            root.join("var/lib/enzimos-control"),
            staging.join("etc/pacman.d"),
            staging.join("var/lib/pacman"),
        ] {
            std::fs::create_dir_all(entry).unwrap();
        }
        std::fs::set_permissions(root.join("etc"), std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::write(staging.join("etc/pacman.d/mirrorlist"), b"mirror").unwrap();
        std::fs::hard_link(
            staging.join("etc/pacman.d/mirrorlist"),
            staging.join("var/lib/pacman/fixture"),
        )
        .unwrap();
        let before = std::fs::metadata(&root).unwrap();
        let destination = File::open(&root).unwrap();
        let source = File::open(&staging).unwrap();
        let mount = mount_identity::id(destination.as_fd(), true).unwrap();
        move_image_children(&source, &destination, Path::new(""), mount).unwrap();
        std::fs::remove_dir(&staging).unwrap();
        let after = std::fs::metadata(&root).unwrap();
        assert_eq!((before.ino(), before.mode()), (after.ino(), after.mode()));
        assert_eq!(
            std::fs::metadata(root.join("etc")).unwrap().mode() & 0o777,
            0o750
        );
        assert!(root.join("var/lib/enzimos-control").is_dir());
        assert!(root.join("etc/pacman.d/gnupg").is_dir());
        assert_eq!(
            std::fs::metadata(root.join("etc/pacman.d/mirrorlist"))
                .unwrap()
                .ino(),
            std::fs::metadata(root.join("var/lib/pacman/fixture"))
                .unwrap()
                .ino(),
        );
    }
}
