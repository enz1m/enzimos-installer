// SPDX-License-Identifier: MIT
//! Bring a finished installation to the newest versions.
//!
//! This starts after the installed system is complete and closed. The work happens in
//! its own process on a copy of the new root, so it can only succeed or change nothing.
use crate::platform::{Profile::*, profile};
use crate::{answer_source::Source, disk_guard, erase, install_session};
use enzimos_platform::{Error, Result, files, json, process, require};
use enzimos_policy::{
    boot_volume::Volume,
    live_update::install_update::{self as update, Progress, Target, Upgrade},
};
use std::{
    io::Write,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

const AREA: &str = "/run/enzimos-install-update";
const MAPPER: &str = "enzimos-install-update";
const MEDIA_ROOT: &str = "enzimos-root";
/// Until the new version is chosen. App updates have their own limit.
const LIMIT: Duration = Duration::from_secs(60 * 60);
/// A child that outlives all of its own limits hangs.
const HANGS: Duration = Duration::from_secs(2 * 60 * 60);

fn say(line: &str) {
    let mut output = std::io::stdout().lock();
    let _ = writeln!(output, "{line}").and_then(|()| output.flush());
}

fn command(program: &str, args: &[&str], input: &[u8]) -> Result<()> {
    let output = process::run(program, args, input, Duration::from_secs(120), 65536)?;
    require(output.status.success(), &process::refusal(program, &output))
}

/// The new partitions, readable without the installer's answers.
pub(crate) struct Disk {
    root: String,
    boot: String,
    encrypted: bool,
}

/// Unlock the new root while the passphrase is still known.
pub(crate) fn unlock(source: &Source) -> Result<Disk> {
    let disk = disk_guard::Disk::open(&source.answers.disk)?;
    let (receipt, _) = erase::receipt_path(&disk)?;
    drop(disk);
    let receipt = json::decode(
        &files::read(&receipt, crate::allocation::MAX_RECEIPT, Some(0), true)?,
        crate::allocation::MAX_RECEIPT,
    )?;
    let partition = |name: &str| {
        receipt["formatted"][name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| Error("installed partition missing in its record".into()))
    };
    let mut root = partition("root")?;
    let boot = match profile()? {
        Pc => partition("esp")?,
        Googlebook => {
            require(
                source.answers.encrypted && receipt["formatted"].get("esp").is_none(),
                "unexpected board partitions",
            )?;
            source.answers.disk.clone()
        }
    };
    if let Some(passphrase) = &source.answers.passphrase {
        command(
            "/usr/bin/cryptsetup",
            &[
                "open",
                "--type",
                "luks2",
                "--disable-keyring",
                "--disable-external-tokens",
                "--key-file",
                "-",
                &root,
                MAPPER,
            ],
            passphrase.as_bytes(),
        )?;
        root = format!("/dev/mapper/{MAPPER}");
    }
    Ok(Disk {
        root,
        boot,
        encrypted: source.answers.encrypted,
    })
}

/// Run the update in a child process and close the disk again, whatever happens to it.
pub(crate) fn run(disk: Result<Disk>) {
    let result = disk.and_then(|disk| {
        let finished = supervise(&disk);
        if let Err(error) = close(&disk) {
            eprintln!("Update after installation: {error}");
        }
        finished
    });
    if let Err(error) = result {
        eprintln!("Update after installation: {error}");
        say("ENZIMOS_UPDATE_RESULT later other");
    }
}

fn close(disk: &Disk) -> Result<()> {
    let mounts = files::read_kernel(
        &PathBuf::from(format!("/proc/{}/mounts", std::process::id())),
        4 * 1024 * 1024,
    )?;
    let mounts = String::from_utf8_lossy(&mounts);
    for name in ["esp", "top"] {
        let path = format!("{AREA}/{name}");
        if mounts.contains(&format!(" {path} ")) {
            command("/usr/bin/umount", &[&path], &[])?;
        }
    }
    if disk.encrypted {
        command("/usr/bin/cryptsetup", &["close", MAPPER], &[])?;
    }
    Ok(())
}

fn supervise(disk: &Disk) -> Result<()> {
    let mut child = std::process::Command::new(std::env::current_exe()?)
        .args(["update-installed-system", &disk.root, &disk.boot])
        .stdin(std::process::Stdio::null())
        .spawn()?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return require(status.success(), "the update ended unexpectedly");
        }
        if started.elapsed() > HANGS {
            child.kill()?;
            child.wait()?;
            return Err(Error("the update did not finish".into()));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The installer window creates this file for "Skip Update".
fn skip_file() -> PathBuf {
    let user = std::env::var("SUDO_UID")
        .ok()
        .and_then(|user| user.parse::<u32>().ok())
        .unwrap_or(0);
    PathBuf::from(format!("/run/user/{user}/enzimos-installer-skip-update"))
}

/// Certificates and signatures cannot be checked with a clock before the media was made.
fn clock_plausible(root: &Path) -> Result<bool> {
    let made = std::fs::metadata(root.join("usr/lib/os-release"))?.mtime();
    let limit = Instant::now() + Duration::from_secs(20);
    loop {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |now| now.as_secs());
        if i64::try_from(now).is_ok_and(|now| now >= made) {
            return Ok(true);
        }
        if Instant::now() >= limit {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn skipped(skip: &Path) -> bool {
    skip.symlink_metadata().is_ok()
}

/// Upgrade a copy of the installed root and choose it.
fn packages<T>(
    run: impl FnOnce(update::Watch<'_>) -> Result<T>,
    skip: &Path,
    reason: &std::cell::Cell<&'static str>,
) -> Result<T> {
    let started = Instant::now();
    let mut last = String::new();
    let mut watch = |progress: Progress| {
        let line = match progress {
            Progress::Checking => "checking".to_owned(),
            Progress::Downloading(done, all) => format!("downloading {done} {all}"),
            Progress::Installing => "installing".to_owned(),
            Progress::Finishing => "finishing".to_owned(),
        };
        if line != last {
            reason.set(match progress {
                Progress::Checking | Progress::Downloading(..) => "network",
                Progress::Installing | Progress::Finishing => "other",
            });
            say(&format!("ENZIMOS_UPDATE_STAGE {line}"));
            last = line;
        }
        require(!skipped(skip), "skipped")?;
        require(started.elapsed() < LIMIT, "the update took too long")
    };
    run(&mut watch)
}

fn pc_packages(
    target: &Target<'_>,
    reason: &std::cell::Cell<&'static str>,
    watch: update::Watch<'_>,
) -> Result<bool> {
    update::prepare(target, MEDIA_ROOT)?;
    match update::upgrade(target, MEDIA_ROOT, watch)? {
        Upgrade::Ready(boot) => {
            say("ENZIMOS_UPDATE_STAGE switching");
            update::switch(target, boot)?;
            Ok(true)
        }
        Upgrade::Current => {
            update::discard(target)?;
            Ok(false)
        }
        Upgrade::Off => {
            reason.set("off");
            Err(Error("updates during installation are turned off".into()))
        }
    }
}

/// The child opens the new root and the PC ESP or reviewed Googlebook disk.
///
/// # Errors
///
/// Fails outside the installer or when the update does not finish; the caller keeps the media version.
pub fn installed(root: &str, device: &str) -> Result<()> {
    crate::setup::live()?;
    let lock = files::Lock::acquire(Path::new(install_session::LOCK), 0)?;
    let area = files::ensure_directory(Path::new(AREA), 0o755, 0)?;
    for name in ["top", "esp"] {
        files::ensure_directory_relative(&area, Path::new(name), 0o755, 0)?;
    }
    let (top, boot) = (Path::new(AREA).join("top"), Path::new(AREA).join("esp"));
    let mount = |kind: &str, options: &str, node: &str, path: &Path| {
        command(
            "/usr/bin/mount",
            &["-t", kind, "-o", options, node, &path.to_string_lossy()],
            &[],
        )
    };
    mount("btrfs", "subvolid=5,compress=zstd:1,noatime", root, &top)?;
    match profile()? {
        Pc => mount("vfat", "fmask=0177,dmask=0077", device, &boot)?,
        Googlebook => {
            require(
                root == format!("/dev/mapper/{MAPPER}"),
                "expected encrypted Googlebook",
            )?;
            return googlebook(&top, device, &skip_file(), &lock);
        }
    }
    let skip = skip_file();
    let volume = Volume::observe_at(&boot)?;
    let control = files::directory(&top.join("enzimos-control"), Some(0))?;
    let target = Target {
        top: &top,
        volume: &volume,
        boot: &boot,
        control: &control,
        lock: &lock,
        uefi: Path::new("/sys/firmware/efi").is_dir(),
    };
    let reason = std::cell::Cell::new("other");
    let system = if clock_plausible(&top.join(MEDIA_ROOT))? {
        packages(|watch| pc_packages(&target, &reason, watch), &skip, &reason)
    } else {
        reason.set("clock");
        Err(Error("the clock of this computer is wrong".into()))
    };
    let chosen = match &system {
        Ok(true) => update::UPDATED_ROOT,
        Ok(false) => MEDIA_ROOT,
        Err(error) => {
            if skipped(&skip) {
                reason.set("skipped");
            } else if error.to_string().contains("space") {
                reason.set("space");
            }
            eprintln!("Update after installation: {error}");
            // A copy that cannot be removed now goes on the first start.
            if let Err(error) = update::discard(&target) {
                eprintln!("Update after installation: {error}");
            }
            say(&format!("ENZIMOS_UPDATE_RESULT later {}", reason.get()));
            return Ok(());
        }
    };
    say("ENZIMOS_UPDATE_STAGE apps");
    let apps = update::update_apps(&target, chosen, &mut || require(!skipped(&skip), "skipped"));
    if let Err(error) = &apps {
        eprintln!("Update after installation: {error}");
    }
    say(if apps.is_ok() {
        "ENZIMOS_UPDATE_RESULT current"
    } else {
        "ENZIMOS_UPDATE_RESULT apps-later"
    });
    Ok(())
}

// The original installation already boots. Only the board publisher may
// arm the other slot, after the detached installation passes every check.
fn googlebook(top: &Path, disk: &str, skip: &Path, lock: &files::Lock) -> Result<()> {
    use enzimos_policy::subvolume;
    use std::os::fd::AsFd;
    let reason = std::cell::Cell::new("other");
    let id = files::random_hex(16)?;
    let name = format!("enzimos-lapis-{id}");
    let root = top.join(&name);
    let media = files::directory(&top.join(MEDIA_ROOT), Some(0))?;
    let parent = files::directory(top, Some(0))?;
    if !clock_plausible(&top.join(MEDIA_ROOT))? {
        say("ENZIMOS_UPDATE_RESULT later clock");
        return Ok(());
    }
    subvolume::snapshot(parent.as_fd(), media.as_fd(), &name, false)?;
    let snapshot = subvolume::observe(files::directory(&root, Some(0))?.as_fd(), &name)?.0;
    let mut publishing = false;
    let mut switched = false;
    let result = (|| -> Result<()> {
        let upgrade = packages(
            |watch| update::upgrade_googlebook(top, MEDIA_ROOT, &name, watch),
            skip,
            &reason,
        )?;
        let ready = match upgrade {
            Upgrade::Off => {
                reason.set("off");
                return Err(Error("updates are turned off".into()));
            }
            Upgrade::Ready(()) => true,
            Upgrade::Current => false,
        };
        reason.set("other");
        require(!skipped(skip), "skipped")?;
        say("ENZIMOS_UPDATE_STAGE apps");
        let apps = top.join("enzimos-control/flatpak-system");
        let copy = top.join(format!("enzimos-control/.apps-{id}"));
        let path = |p: &Path| p.to_string_lossy().into_owned();
        command(
            "/usr/bin/cp",
            &["-a", "--reflink=always", "-T", &path(&apps), &path(&copy)],
            &[],
        )?;
        update::update_apps_at(&root, Some(&path(&copy)), &mut || {
            require(!skipped(skip), "skipped")
        })?;
        require(!skipped(skip), "skipped")?;
        say("ENZIMOS_UPDATE_STAGE switching");
        if ready {
            publishing = true;
            command(
                "/usr/bin/python3",
                &[
                    "-Es",
                    "/usr/lib/enzimos-lapis/install.py",
                    "upgrade",
                    disk,
                    &name,
                ],
                &[],
            )?;
        }
        switched = ready;
        command(
            "/usr/bin/mv",
            &["--exchange", "--no-copy", "-T", &path(&copy), &path(&apps)],
            &[],
        )?;
        Ok(())
    })();
    if !publishing {
        if let Err(error) = update::discard_unpublished_googlebook(top, &snapshot, lock) {
            eprintln!("Installer snapshot cleanup: {error}");
        }
    }
    let copy = format!(".apps-{id}");
    let control = files::directory(&top.join("enzimos-control"), Some(0))?;
    if files::optional_directory_relative(&control, Path::new(&copy), Some(0))?.is_some() {
        if let Err(error) = files::remove_tree(&control, copy.as_ref(), 1_000_000) {
            eprintln!("Installer app staging cleanup: {error}");
        }
    }
    if let Err(error) = result {
        if switched {
            eprintln!("App update after installation: {error}");
            say("ENZIMOS_UPDATE_RESULT apps-later");
            return Ok(());
        }
        if skipped(skip) {
            reason.set("skipped")
        } else if error.to_string().contains("space") {
            reason.set("space")
        }
        eprintln!("Update after installation: {error}");
        say(&format!("ENZIMOS_UPDATE_RESULT later {}", reason.get()));
    } else {
        say("ENZIMOS_UPDATE_RESULT current")
    }
    Ok(())
}
