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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("display-handoff-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("class/drm")).unwrap();
            fs::create_dir_all(root.join("drivers")).unwrap();
            Fixture(root)
        }
        fn drm(&self) -> std::path::PathBuf {
            self.0.join("class/drm")
        }
        fn device(&self, name: &str, driver: &str) -> std::path::PathBuf {
            let device = self.0.join("devices").join(name);
            fs::create_dir_all(&device).unwrap();
            fs::create_dir_all(self.0.join("drivers").join(driver)).unwrap();
            symlink(self.0.join("drivers").join(driver), device.join("driver")).unwrap();
            device
        }
        fn node(&self, name: &str, device: &Path) {
            let node = self.0.join("nodes").join(name);
            fs::create_dir_all(&node).unwrap();
            symlink(device, node.join("device")).unwrap();
            symlink(&node, self.drm().join(name)).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn single_intel_gpu_gets_the_option() {
        let f = Fixture::new("intel");
        let gpu = f.device("0000:00:02.0", "i915");
        f.node("card1", &gpu);
        f.node("renderD128", &gpu);
        f.node("card1-eDP-1", &gpu);
        let mut options = "quiet splash".to_owned();
        add(&mut options, &f.drm());
        assert_eq!(options, "quiet splash fbcon=vc:2-63,nodefer");
        add(&mut options, &f.drm());
        assert_eq!(options.matches("fbcon=").count(), 1);
    }

    #[test]
    fn virtio_behind_its_pci_transport_is_admitted() {
        let f = Fixture::new("virtio");
        let gpu = f.device("0000:00:01.0", "virtio-pci");
        let child = gpu.join("virtio0");
        fs::create_dir_all(&child).unwrap();
        fs::create_dir_all(f.0.join("drivers/virtio_gpu")).unwrap();
        symlink(f.0.join("drivers/virtio_gpu"), child.join("driver")).unwrap();
        f.node("card0", &gpu);
        f.node("renderD128", &gpu);
        assert!(supported(&f.drm()));
    }

    #[test]
    fn other_drivers_and_topologies_keep_the_console() {
        let f = Fixture::new("nvidia");
        let gpu = f.device("0000:01:00.0", "nvidia");
        f.node("card0", &gpu);
        f.node("renderD128", &gpu);
        assert!(!supported(&f.drm()));

        let f = Fixture::new("hybrid");
        let intel = f.device("0000:00:02.0", "i915");
        let other = f.device("0000:01:00.0", "amdgpu");
        f.node("card0", &intel);
        f.node("renderD128", &intel);
        f.node("card1", &other);
        f.node("renderD129", &other);
        assert!(!supported(&f.drm()));

        let f = Fixture::new("split");
        let display = f.device("0000:00:02.0", "i915");
        let render = f.device("0000:00:03.0", "i915");
        f.node("card0", &display);
        f.node("renderD128", &render);
        assert!(!supported(&f.drm()));

        assert!(!supported(Path::new("/nonexistent/drm")));
    }
}
