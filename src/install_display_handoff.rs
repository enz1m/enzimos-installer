// SPDX-License-Identifier: MIT
//! Kernel option for the seamless graphical session handoff.
//!
//! Keeping the framebuffer console off the first virtual terminal lets the
//! public frame survive the moment logind switches it back to text mode
//! between compositors. The installed render-node holder decides at each boot
//! whether the handoff runs, and it admits only a single Intel or VirtIO GPU.
//! Other topologies keep the console on the first terminal, the path they were
//! qualified with, so the option is added only where the holder would run.
use std::fs;
use std::path::Path;

const OPTION: &str = "fbcon=vc:2-63,nodefer";

fn driver(device: &Path) -> Option<String> {
    let link = fs::read_link(device.join("driver")).ok()?;
    Some(link.file_name()?.to_str()?.to_owned())
}

fn admitted_driver(device: &Path) -> bool {
    match driver(device).as_deref() {
        Some("i915" | "xe" | "virtio_gpu") => true,
        // A VirtIO GPU can expose the PCI transport as the device's driver.
        Some("virtio-pci") => {
            let children: Vec<_> = fs::read_dir(device)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().starts_with("virtio"))
                .collect();
            children.len() == 1 && driver(&children[0].path()).as_deref() == Some("virtio_gpu")
        }
        _ => false,
    }
}

/// Whether the DRM class directory shows exactly one card and one render
/// node on the same admitted device.
fn supported(drm: &Path) -> bool {
    let Ok(entries) = fs::read_dir(drm) else {
        return false;
    };
    let mut cards = Vec::new();
    let mut nodes = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let numbered = |prefix: &str| {
            name.strip_prefix(prefix)
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        };
        if numbered("card") {
            cards.push(entry.path());
        } else if numbered("renderD") {
            nodes.push(entry.path());
        }
    }
    let ([card], [node]) = (cards.as_slice(), nodes.as_slice()) else {
        return false;
    };
    let (Ok(card), Ok(node)) = (card.join("device").canonicalize(), node.join("device").canonicalize())
    else {
        return false;
    };
    card == node && admitted_driver(&card)
}

/// Appends the option to the installed command line on supported hardware.
pub(crate) fn add(root_options: &mut String, drm: &Path) {
    if supported(drm) && !root_options.split_whitespace().any(|o| o.starts_with("fbcon=")) {
        root_options.push(' ');
        root_options.push_str(OPTION);
    }
}
