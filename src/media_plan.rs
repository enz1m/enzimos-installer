// SPDX-License-Identifier: MIT
//! Bind the offline package pool to its declared identities and conditional GPU set.
use enzimos_platform::{Error, Result, files, json, require, stream_copy};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::unix::fs::MetadataExt,
    path::Path,
};
pub const NVIDIA: [&str; 4] = [
    "lib32-nvidia-utils",
    "nvidia-open",
    "nvidia-open-lts",
    "nvidia-utils",
];
const IMAGE_NVIDIA: [&str; 9] = [
    "egl-gbm",
    "egl-wayland",
    "egl-wayland2",
    "egl-x11",
    "eglexternalplatform",
    "linux-firmware-nvidia",
    "nvidia-open",
    "nvidia-open-lts",
    "nvidia-utils",
];
pub(crate) fn nvidia_packages(manifest: &Value) -> &'static [&'static str] {
    if manifest.get("system_image").is_some() {
        &IMAGE_NVIDIA
    } else {
        &NVIDIA
    }
}
const XWAYLAND_RUNTIME: [&str; 5] = [
    "xorg-xwayland",
    "xorg-xkbcomp",
    "xkeyboard-config",
    "libbsd",
    "libmd",
];
pub(crate) const XWAYLAND_FILES: [(&str, &str, u32); 2] = [
    (
        "usr/lib/enzimos-desktop/compositor/hyprland-current-build/Xwayland",
        "binary_sha256",
        0o755,
    ),
    (
        "usr/share/licenses/enzimos-desktop/Xwayland-COPYING",
        "notice_sha256",
        0o644,
    ),
];

fn sha256(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn xwayland(receipt: &Value) -> Result<()> {
    json::fields(
        receipt,
        "sha256 url version build_revision binary_sha256 notice_sha256",
    )?;
    let version = receipt["version"]
        .as_str()
        .filter(|v| {
            v.len() <= 32
                && v.split('.').count() == 3
                && v.split('.')
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
        .ok_or_else(|| Error("Xwayland version encoding".into()))?;
    require(
        receipt["url"]
            == format!("https://www.x.org/releases/individual/xserver/xwayland-{version}.tar.xz")
            && ["sha256", "binary_sha256", "notice_sha256"]
                .iter()
                .all(|key| receipt[key].as_str().is_some_and(sha256)),
        "Xwayland source URL or digest differs",
    )?;
    let revision = receipt["build_revision"].as_str().unwrap_or_default();
    let mut fields = revision.split(' ');
    require(
        fields.next() == Some("xwayland")
            && fields.next().is_some_and(sha256)
            && fields.next().is_some_and(sha256)
            && fields.next().is_none(),
        "Xwayland build revision differs",
    )
}

pub(crate) fn has_desktop(body: &Value) -> bool {
    body.get("desktop_package").is_some()
        || body["desktop_preview_files"]
            .as_u64()
            .is_some_and(|count| count > 0)
}

pub(crate) fn installed_desktop(root: &File, manifest: &Value) -> Result<()> {
    if manifest.get("desktop_package").is_none() {
        return Ok(());
    }
    let receipt = &manifest["desktop_xwayland"];
    for (path, digest, mode) in XWAYLAND_FILES {
        let (_, member) = enzimos_policy::file_overlay::capture(root, path, 0)?;
        let file = files::open_relative(root, Path::new(path))?;
        let metadata = file.metadata()?;
        require(
            member["kind"] == "file"
                && member["inode"] == serde_json::json!(files::identity(&metadata))
                && metadata.mode() & 0o7777 == mode
                && stream_copy::hash_borrowed(&file, 32 * 1024 * 1024, Some(0))?.1
                    == receipt[digest],
            "installed Xwayland file differs from its media receipt",
        )?;
    }
    Ok(())
}

pub fn manifest(body: &Value, members: &BTreeMap<String, String>, now_millis: u64) -> Result<()> {
    let mut fields = "native_apps activity_service ai_runtime secure_media schema label development_artifact release_authorized native_policy cohort_plan_sha256 package_count nvidia_conditional trust_lock_sha256 review_before kernel live installer_sha256 desktop_preview_files flatpaks update_client mcp_center backend".to_owned();
    if body.get("native_rust").is_some() {
        fields.push_str(" native_rust");
    }
    if body.get("recovery_env").is_some() {
        fields.push_str(" recovery_env");
    }
    if body.get("enzimos_flatpaks").is_some() {
        use crate::flatpak_media::{ENZIMOS, FLATHUB};
        fields.push_str(" enzimos_flatpaks");
        if !ENZIMOS.declared(body)?.is_empty() && FLATHUB.declared(body)?.is_empty() {
            require(
                ["apps.txt", FLATHUB.remote_file, "repo/config"]
                    .iter()
                    .all(|path| members.contains_key(&FLATHUB.member(path))),
                "enzimOS Flatpak source without the Flathub runtime source",
            )?;
        }
    }
    if body.get("desktop_package").is_some() {
        fields.push_str(" desktop_package");
        require(
            body["desktop_preview_files"] == 0 && body.get("desktop_xwayland").is_some(),
            "managed desktop requires a companion receipt and no overlay",
        )?;
    }
    if let Some(receipt) = body.get("desktop_xwayland") {
        fields.push_str(" desktop_xwayland");
        require(
            has_desktop(body),
            "Xwayland receipt without a desktop payload",
        )?;
        xwayland(receipt)?;
    }
    if body.get("surface_touch").is_some() {
        fields.push_str(" surface_touch");
        require(
            members.contains_key("surface-files.txt")
                && body["storage_payload"]["surface_bytes"]
                    .as_u64()
                    .is_some_and(|bytes| bytes > 0),
            "IPTS DKMS payload lacks its offline package list or storage accounting",
        )?;
    }
    if let Some(payload) = body.get("storage_payload") {
        fields.push_str(" storage_payload");
        crate::install_capacity::validate(payload)?;
    }
    if let Some(image) = body.get("system_image") {
        fields.push_str(" system_image");
        json::fields(image, "sha256 packages_sha256")?;
        require(
            body.get("desktop_package").is_some()
                && body.get("recovery_env").is_none()
                && members.contains_key("nvidia-devices.txt")
                && members
                    .get("live.sfs")
                    .is_some_and(|hash| image["sha256"] == *hash)
                && members
                    .get("system-packages.txt")
                    .is_some_and(|hash| image["packages_sha256"] == *hash),
            "shared system image or its package inventory differs from media declaration",
        )?;
    }
    json::fields(body, &fields)?;
    require(
        body["schema"] == 1
            && body["development_artifact"] == true
            && body["release_authorized"] == false
            && body["live"]["graphical_installer"] == true,
        "installation media role or schema refused",
    )?;
    // The package trust review is a one-time record; the media does not expire with it.
    require(
        body["review_before"]
            .as_str()
            .is_some_and(|v| v.len() <= 64),
        "media review record bound",
    )?;
    let _ = now_millis;
    for key in [
        "cohort_plan_sha256",
        "trust_lock_sha256",
        "installer_sha256",
    ] {
        let hash = body[key]
            .as_str()
            .ok_or_else(|| Error("media digest missing".into()))?;
        require(sha256(hash), "media digest encoding")?;
    }
    if body.get("system_image").is_some() {
        require(
            !members.keys().any(|path| {
                !path.contains('/')
                    && path.ends_with(".pkg.tar.zst")
                    && path != "ipts-dkms.pkg.tar.zst"
            }),
            "shared image contains a duplicate standalone native archive",
        )?;
        return Ok(());
    }
    require(
        members
            .get("native-policy.pkg.tar.zst")
            .is_some_and(|digest| body["native_policy"]["sha256"] == *digest),
        "native policy package differs from media declaration",
    )?;
    for (key, path) in [
        ("backend", "backend.pkg.tar.zst"),
        ("update_client", "update-client.pkg.tar.zst"),
        ("mcp_center", "mcp-center.pkg.tar.zst"),
    ] {
        if body[key].is_null() {
            require(
                !members.contains_key(path),
                "undeclared native media component",
            )?;
        } else {
            require(
                members
                    .get(path)
                    .is_some_and(|digest| body[key]["sha256"] == *digest),
                "native media component digest differs",
            )?;
        }
    }
    Ok(())
}
pub fn declarations(bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    require(
        bytes.len() <= 1024 * 1024,
        "offline package identities byte bound",
    )?;
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error("offline package identities encoding".into()))?;
    let mut identities = BTreeMap::new();
    for line in text.lines() {
        let (name, version) = line
            .split_once(' ')
            .ok_or_else(|| Error("offline package identity row".into()))?;
        enzimos_policy::package_archive::metadata(&format!(
            "pkgname = {name}\npkgver = {version}\narch = any\n"
        ))?;
        require(
            identities.len() < 1024 && identities.insert(name.into(), version.into()).is_none(),
            "duplicate or excessive offline package identities",
        )?;
    }
    require(
        !identities.is_empty(),
        "offline package identity list empty",
    )?;
    Ok(identities)
}
pub fn pool(
    base: &[String],
    nvidia: &[String],
    surface: &[String],
    declared: &BTreeMap<String, String>,
    observed: &BTreeMap<String, Value>,
    manifest: &Value,
) -> Result<Vec<String>> {
    pool_with_image(
        base,
        nvidia,
        surface,
        declared,
        observed,
        manifest,
        &BTreeMap::new(),
    )
}
pub(crate) fn pool_with_image(
    base: &[String],
    nvidia: &[String],
    surface: &[String],
    declared: &BTreeMap<String, String>,
    observed: &BTreeMap<String, Value>,
    manifest: &Value,
    image: &BTreeMap<String, String>,
) -> Result<Vec<String>> {
    let files = base
        .iter()
        .chain(nvidia.iter())
        .chain(surface.iter())
        .cloned()
        .collect::<BTreeSet<_>>();
    require(
        (!base.is_empty() || !image.is_empty())
            && files.len() == base.len() + nvidia.len() + surface.len()
            && (image.is_empty() || nvidia.len() == IMAGE_NVIDIA.len())
            && files == observed.keys().cloned().collect()
            && files.len() == declared.len()
            && manifest["package_count"].as_u64() == Some(files.len() as u64),
        "offline package pool differs from declaration",
    )?;
    let mut seen = BTreeSet::new();
    let mut conditional = BTreeSet::new();
    let mut surface_names = BTreeSet::new();
    for (file, identity) in observed {
        json::fields(identity, "name version")?;
        let name = identity["name"]
            .as_str()
            .ok_or_else(|| Error("package name missing".into()))?;
        require(
            seen.insert(name)
                && !image.contains_key(name)
                && declared
                    .get(name)
                    .is_some_and(|version| identity["version"] == *version),
            "offline archive identity differs from declared package",
        )?;
        let version = identity["version"]
            .as_str()
            .ok_or_else(|| Error("package version missing".into()))?;
        require(
            enzimos_policy::package_archive::filename_matches(file, name, version),
            "offline filename differs from admitted archive identity",
        )?;
        require(
            nvidia.contains(file) == nvidia_packages(manifest).contains(&name),
            "NVIDIA conditional package classification differs",
        )?;
        if nvidia.contains(file) {
            conditional.insert(name.to_owned());
        }
        if surface.contains(file) {
            surface_names.insert(name);
        }
        require(
            manifest.get("surface_touch").is_none()
                || !crate::surface_touch::REQUIRED_ARCH.contains(&name)
                || surface.contains(file),
            "IPTS build prerequisites must be hardware conditional",
        )?;
    }
    require(
        manifest["nvidia_conditional"] == serde_json::json!(conditional.iter().collect::<Vec<_>>()),
        "NVIDIA package declaration differs",
    )?;
    if let Some(row) = manifest.get("surface_touch") {
        require(
            row["arch_packages"] == serde_json::json!(surface_names)
                && crate::surface_touch::REQUIRED_ARCH
                    .iter()
                    .all(|name| surface_names.contains(name)),
            "IPTS conditional cohort differs or lacks DKMS and kernel headers",
        )?;
        for kernel in ["linux", "linux-lts"] {
            require(
                image
                    .get(kernel)
                    .or_else(|| declared.get(kernel))
                    .is_some_and(|version| {
                        declared.get(&format!("{kernel}-headers")) == Some(version)
                    }),
                "IPTS kernel and header versions must match",
            )?;
        }
    } else {
        require(surface.is_empty(), "undeclared IPTS Arch cohort")?;
    }
    if manifest.get("desktop_xwayland").is_some() {
        require(
            XWAYLAND_RUNTIME
                .iter()
                .all(|name| seen.contains(name) || image.contains_key(*name)),
            "Xwayland runtime package cohort incomplete",
        )?;
    }
    Ok(files.into_iter().collect())
}
pub fn select(base: &[String], nvidia: &[String], requested: bool) -> Result<Vec<String>> {
    require(
        !requested || matches!(nvidia.len(), n if n == NVIDIA.len() || n == IMAGE_NVIDIA.len()),
        "requested NVIDIA driver requires the complete offline cohort",
    )?;
    let mut selected = base.to_vec();
    if requested {
        selected.extend_from_slice(nvidia);
    }
    Ok(selected)
}
