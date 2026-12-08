// SPDX-License-Identifier: MIT
//! Publish the boot theme through the original configuration description.
use crate::package_handoff::Received;
use enzimos_platform::{Result, files, require};
use std::path::Path;
pub(crate) const NAME: &str = "etc/plymouth/plymouthd.conf";
const MAX: usize = 65536;
// The daemon settings the native theme needs. Device scale 1 lets the theme
// size its tiered artwork in physical pixels instead of Plymouth upscaling it.
const SETTINGS: [(&str, &str); 2] = [("Theme", "enzimos"), ("DeviceScale", "1")];

pub(crate) fn render(input: &str) -> Result<String> {
    require(
        input.len() <= MAX
            && !input.contains(['\0', '\r'])
            && input.lines().all(|l| l.len() <= 4096),
        "Plymouth daemon configuration bounds",
    )?;
    let mut lines = input.lines().map(str::to_owned).collect::<Vec<_>>();
    let mut daemon = None;
    let mut found = [None; SETTINGS.len()];
    let mut in_daemon = false;
    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate() {
        let text = line.trim();
        if text.is_empty() || text.starts_with(['#', ';']) {
            continue;
        }
        if text.starts_with('[') {
            require(
                text.ends_with(']')
                    && text.len() > 2
                    && !text[1..text.len() - 1].contains(['[', ']']),
                "ambiguous Plymouth section",
            )?;
            if in_daemon {
                end = i;
            }
            in_daemon = text == "[Daemon]";
            if in_daemon {
                require(
                    daemon.replace(i).is_none(),
                    "duplicate Plymouth daemon section",
                )?;
            }
        } else {
            let (key, _) = text
                .split_once('=')
                .ok_or_else(|| enzimos_platform::Error("Plymouth assignment shape".into()))?;
            require(!key.trim().is_empty(), "Plymouth empty configuration key")?;
            if let Some(slot) = SETTINGS
                .iter()
                .position(|(name, _)| in_daemon && key.trim() == *name)
            {
                require(
                    found[slot].replace(i).is_none(),
                    "duplicate Plymouth daemon setting",
                )?;
            }
        }
    }
    let mut missing = Vec::new();
    for ((name, value), index) in SETTINGS.iter().zip(found) {
        let exact = format!("{name}={value}");
        match index {
            // Preserve an already exact publication rather than replacing its inode.
            Some(index) if lines[index] != exact => lines[index] = exact,
            Some(_) => {}
            None => missing.push(exact),
        }
    }
    if daemon.is_some() {
        lines.splice(end..end, missing);
    } else if !missing.is_empty() {
        if lines.last().is_some_and(|line| !line.is_empty()) {
            lines.push(String::new());
        }
        lines.push("[Daemon]".into());
        lines.extend(missing);
    }
    let output = lines.join("\n") + "\n";
    require(
        output.len() <= MAX,
        "Plymouth generated configuration bound",
    )?;
    Ok(output)
}
pub(crate) fn prepare(context: &Received) -> Result<String> {
    context.recheck()?;
    let parent =
        files::ensure_directory_relative(&context.target, Path::new("etc/plymouth"), 0o755, 0)?;
    let name = Path::new("plymouthd.conf");
    let old = files::optional_relative(&parent, name)?;
    let original_identity = old
        .as_ref()
        .map(|file| file.metadata().map(|m| files::identity(&m)))
        .transpose()?;
    let before = old
        .as_ref()
        .map(|file| files::read_file(file, MAX, Some(0), true))
        .transpose()?
        .unwrap_or_default();
    let input = std::str::from_utf8(&before)
        .map_err(|_| enzimos_platform::Error("Plymouth daemon encoding".into()))?;
    let output = render(input)?;
    context.recheck()?;
    if let (Some(original), Some(identity)) = (&old, original_identity) {
        let named = files::open_relative(&parent, name)?;
        require(
            files::identity(&original.metadata()?) == identity
                && files::identity(&named.metadata()?) == identity,
            "original Plymouth configuration changed before publication",
        )?;
    }
    if before != output.as_bytes() {
        if let Some(original) = &old {
            files::atomic_replace_original(
                &parent,
                name,
                output.as_bytes(),
                0o644,
                Some(0),
                MAX,
                original,
            )?;
        } else {
            files::atomic_relative(&parent, name, output.as_bytes(), 0o644, Some(0), false, MAX)?;
        }
    }
    verify(&context.target)?;
    require(
        files::read_file(&files::open_relative(&parent, name)?, MAX, Some(0), true)?
            == output.as_bytes(),
        "Plymouth exact publication readback changed",
    )?;
    context.recheck()?;
    Ok(NAME.into())
}
pub(crate) fn verify(root: &std::fs::File) -> Result<()> {
    let bytes = files::read_file(
        &files::open_relative(root, Path::new(NAME))?,
        MAX,
        Some(0),
        true,
    )?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| enzimos_platform::Error("Plymouth daemon encoding".into()))?;
    require(
        render(text)?.as_bytes() == bytes,
        "installed Plymouth daemon does not select exact native boot theme",
    )
}
/// Refuse to publish an image that would fall back to the distribution theme.
pub(crate) fn verify_initramfs(
    context: &Received,
    media: &crate::media_packages::Admitted,
    name: &str,
) -> Result<()> {
    let output = crate::install_config_tools::tool_output(
        context,
        media,
        "/usr/bin/lsinitcpio",
        &["--cpio", "--list", &format!("/{name}")],
        &[],
        std::time::Duration::from_secs(120),
        &[],
    )?;
    verify_initramfs_listing(&output)
}

fn verify_initramfs_listing(output: &[u8]) -> Result<()> {
    let listing = std::str::from_utf8(output)
        .map_err(|_| enzimos_platform::Error("Plymouth initramfs listing encoding".into()))?;
    require(
        [
            NAME,
            "usr/lib/plymouth/script.so",
            "usr/share/plymouth/themes/enzimos/enzimos.plymouth",
            "usr/share/plymouth/themes/enzimos/enzimos.script",
        ]
        .into_iter()
        .all(|path| {
            listing
                .lines()
                .any(|line| line.trim_start_matches("./") == path)
        }) && listing.lines().any(|line| {
            line.trim_start_matches("./")
                .strip_prefix("usr/share/plymouth/themes/enzimos/")
                .is_some_and(|name| !name.contains('/') && name.ends_with(".png"))
        }),
        "installed initramfs is missing the enzimOS Plymouth theme",
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_the_generated_initramfs_for_the_script_and_theme_assets() {
        let enzim = b"etc/plymouth/plymouthd.conf
usr/lib/plymouth/script.so
usr/share/plymouth/themes/enzimos/enzimos.plymouth
usr/share/plymouth/themes/enzimos/enzimos.script
usr/share/plymouth/themes/enzimos/lockup-512.png
";
        assert!(verify_initramfs_listing(enzim).is_ok());
        assert!(
            verify_initramfs_listing(
                b"etc/plymouth/plymouthd.conf
usr/lib/plymouth/script.so
usr/share/plymouth/themes/enzimos/enzimos.plymouth
usr/share/plymouth/themes/enzimos/enzimos.script
"
            )
            .is_err(),
            "a theme without its artwork falls back to blank sprites"
        );
        assert!(
            verify_initramfs_listing(
                b"etc/plymouth/plymouthd.conf
usr/share/plymouth/themes/bgrt/bgrt.plymouth
"
            )
            .is_err()
        );
    }

    #[test]
    fn theme_selection_preserves_other_settings_and_refuses_ambiguous_daemon_configuration() {
        let current = "[Daemon]\nTheme=enzimos\nShowDelay=0\nDeviceScale=1\n";
        assert_eq!(render(current).unwrap(), current);
        assert_eq!(
            render(
                "# vendor\n[Daemon]\nTheme=old\nShowDelay=5\nDeviceScale=2\n[Other]\nTheme=keep\n"
            )
            .unwrap(),
            "# vendor\n[Daemon]\nTheme=enzimos\nShowDelay=5\nDeviceScale=1\n[Other]\nTheme=keep\n"
        );
        assert_eq!(
            render("[Daemon]\nShowDelay=3\n[Other]\nX=y\n").unwrap(),
            "[Daemon]\nShowDelay=3\nTheme=enzimos\nDeviceScale=1\n[Other]\nX=y\n"
        );
        assert_eq!(
            render("[Daemon]\nTheme=enzimos\n").unwrap(),
            "[Daemon]\nTheme=enzimos\nDeviceScale=1\n"
        );
        assert_eq!(
            render("").unwrap(),
            "[Daemon]\nTheme=enzimos\nDeviceScale=1\n"
        );
        for bad in [
            "[Daemon]\nTheme=a\nTheme=b\n",
            "[Daemon]\nDeviceScale=1\nDeviceScale=2\n",
            "[Daemon]\n[Daemon]\n",
            "[Daemon\n",
            "[Daemon]\ninvalid\n",
            "[Daemon]\nTheme=a\r\n",
            "[Daemon]\nTheme=a\0\n",
        ] {
            assert!(render(bad).is_err(), "{bad:?}");
        }
    }
}
