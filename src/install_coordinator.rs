// SPDX-License-Identifier: MIT
//! Native storage-to-boot preparation with one original operation lifetime.
use crate::platform::{Profile::*, profile};
use crate::{
    answer_source::Source, answers::Partition, install_session::Session, media_packages::Admitted,
};
use enzimos_platform::{Error, Result, require};
use serde_json::{Value, json as value};
use std::path::Path;

pub fn prepare_bootable(source: &Source) -> Result<Value> {
    run(source, false)
}
pub fn install_and_finish(source: &Source) -> Result<Value> {
    run(source, true)
}
fn run(source: &Source, finish: bool) -> Result<Value> {
    run_with_lock(source, finish, None, false, false)
}
pub(crate) fn prepare_with_lock(
    source: &Source,
    lock: enzimos_platform::files::Lock,
) -> Result<Value> {
    run_with_lock(source, false, Some(lock), false, false)
}
pub(crate) fn prepare_graphical(source: &Source) -> Result<Value> {
    prepare_fresh(source, false, true)
}
pub(crate) fn prepare_fresh(source: &Source, finish: bool, graphical: bool) -> Result<Value> {
    source.recheck()?;
    let lock = enzimos_platform::files::Lock::acquire(Path::new(crate::install_session::LOCK), 0)?;
    run_with_lock(source, finish, Some(lock), graphical, true)
}
pub(crate) fn finish_with_lock(
    source: &Source,
    lock: enzimos_platform::files::Lock,
) -> Result<Value> {
    run_with_lock(source, true, Some(lock), false, false)
}
fn run_with_lock(
    source: &Source,
    finish: bool,
    lock: Option<enzimos_platform::files::Lock>,
    graphical: bool,
    fresh: bool,
) -> Result<Value> {
    source.recheck()?;
    require(
        profile()? == Pc || (graphical && fresh && !finish),
        "Googlebook requires a fresh graphical installation",
    )?;
    require(
        graphical || !source.answers.update,
        "updating during installation needs the graphical installer",
    )?;
    use enzimos_policy::installer_mount_area::Area;
    let areas = if fresh {
        None
    } else {
        Some((Area::observe_storage()?, Area::observe_target()?))
    };
    require(
        source.answers.partition != Partition::Alongside
            || source.boot_security.receipt()?["firmware"]["uefi"] == true,
        "alongside installation requires the original UEFI boot context",
    )?;
    // All signed offline inputs and staged owner credentials are admitted before
    // the first disk mutation, then retained through the last worker and teardown.
    let media = Admitted::open_checked(source.answers.gpu, source.answers.verify_media)?;
    if source.boot_security.uses_shim() {
        for (file, _, sha256) in crate::install_boot_secure::SHIM_FILES {
            crate::install_boot_secure::shim_member(&media, file, sha256)?;
        }
    }
    let session = match lock {
        Some(lock) => Session::with_lock(source, lock)?,
        None => Session::open(source)?,
    };
    if let Some(copy) = &source.test_copy {
        copy.independent(session.disk().number)?;
    }
    require(
        !media
            .media
            .physical_leaves()
            .contains(&session.disk().number),
        "installation medium cannot be the target",
    )?;
    let (erase_path, boot) = crate::erase::receipt_path(session.disk())?;
    let name = format!(
        "coordinator-{}",
        erase_path.file_name().unwrap().to_str().unwrap()
    );
    let path = Path::new("/run/enzimos-install-native").join(name);
    if path.try_exists()? || erase_path.try_exists()? {
        if graphical {
            crate::install_ui::storage_write_started()?;
        }
        return Err(Error("previous disk operation; no replay allowed".into()));
    }
    if source.boot_security.receipt()?["firmware"]["uefi"] == true {
        crate::install_boot_firmware::check_space()?;
    }
    // A rejected --no-act must leave neither one-shot mount areas nor
    // installation journals behind. Never preview over a previous attempt.
    let preview = match source.answers.partition {
        Partition::Alongside => {
            let trial = crate::alongside::preview(source, &media, &session);
            if graphical && trial.is_err() && erase_path.try_exists()? {
                crate::install_ui::storage_write_started()?;
            }
            Some(trial?)
        }
        Partition::Erase => None,
    };
    let (storage_area, target_area) = if let Some(areas) = areas {
        areas
    } else {
        if preview.is_none() {
            crate::erase::check_target(source, &media, session.disk())?;
        }
        session.prepare_areas(source)?;
        (Area::observe_storage()?, Area::observe_target()?)
    };
    let initial = crate::install_coordinator_record::initial(
        &boot,
        &session.disk().observation()?,
        &source.answers.review(),
        &source.binding()?,
        &media.media.manifest_sha256,
    )?;
    media.recheck()?;
    session.recheck(source)?;
    storage_area.recheck()?;
    target_area.recheck()?;
    let offline_apps = crate::flatpak_media::has_offline_apps(&media.manifest)?;
    let mut store = crate::install_coordinator_record::Store::create(&path, initial)?;
    if graphical {
        crate::install_ui::progress(crate::install_ui::Stage::Disk)?;
        crate::install_ui::storage_write_started()?;
    }
    let partitioned = match preview {
        None => crate::erase::apply_session(source, &media, &session),
        Some(plan) => crate::alongside::apply(source, &media, &session, plan),
    }
    .map_err(|error| Error(format!("installer reviewed partition allocation: {error}")))?;
    media.recheck()?;
    session.recheck(source)?;
    storage_area.recheck()?;
    target_area.recheck()?;
    store.checkpoint("partitioned", &partitioned)?;
    let formatted = crate::format::apply_session(source, &session)
        .map_err(|error| Error(format!("installer fresh filesystem formatting: {error}")))?;
    media.recheck()?;
    session.recheck(source)?;
    storage_area.recheck()?;
    target_area.recheck()?;
    store.checkpoint("formatted", &formatted)?;
    let root = crate::root_prepare::prepare_session(source, &session)
        .map_err(|error| Error(format!("installer root filesystem preparation: {error}")))?;
    media.recheck()?;
    session.recheck(source)?;
    storage_area.recheck()?;
    target_area.recheck()?;
    store.checkpoint("root-ready", &root)?;
    let subvolumes =
        crate::subvolume_prepare::prepare_session(source, &session).map_err(|error| {
            Error(format!(
                "installer protected subvolume preparation: {error}"
            ))
        })?;
    media.recheck()?;
    session.recheck(source)?;
    storage_area.recheck()?;
    target_area.recheck()?;
    store.checkpoint("subvolumes-ready", &subvolumes)?;
    let mut finish_receipt = Value::Null;
    let package = crate::target_storage::with_session_complete(
        source,
        session,
        |target| {
            target.mount_environment()?;
            if graphical {
                crate::install_ui::progress(crate::install_ui::Stage::Packages)?;
            }
            let package = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(crate::package_client::launch_bootable(target, &media))?;
            target.recheck()?;
            storage_area.recheck()?;
            target_area.recheck_covered()?;
            media.recheck()?;
            if profile()? == Googlebook {
                target.prepare_board()?;
            }
            Ok(package)
        },
        |package, storage| {
            // Completion runs while Target still retains the original lock, after
            // normal unmount, mapper retirement and final storage receipt readback.
            source.recheck()?;
            storage_area.recheck()?;
            target_area.recheck()?;
            media.recheck()?;
            if profile()? == Googlebook {
                storage.publish_board()?;
            }
            store.checkpoint("bootable", package)?;
            store.checkpoint("storage-closed", package)?;
            if finish {
                if source.boot_security.uses_shim()
                    && let Some(owner) = source.boot_security.material()
                {
                    println!(
                        "Remove the installation medium before starting the installed system."
                    );
                    println!(
                        "In MokManager, choose Enroll key from disk, select the installed drive,"
                    );
                    println!("then choose ENROLL_THIS_KEY.cer in its top folder.");
                    println!(
                        "Confirm only if the fingerprint matches {}.",
                        owner.mok_fingerprint()
                    );
                    println!(
                        "Unlock with your disk passphrase and sign in to finish TPM setup in Welcome."
                    );
                }
                let line = crate::install_ui::pass_line(source)?;
                println!("{line}");
                if let Ok(mut serial) = std::fs::OpenOptions::new().write(true).open("/dev/ttyS0") {
                    let _ = std::io::Write::write_all(&mut serial, format!("{line}\n").as_bytes());
                }
                finish_receipt =
                    crate::install_finish::request(source, &media, &store, package, storage)?;
            }
            Ok(())
        },
    )?;
    storage_area.recheck()?;
    target_area.recheck()?;
    Ok(
        value!({"schema":1,"status":"bootable-base-prepared","package_journal":package,
        "desktop_pending":false,"flatpaks_pending":false,
        "desktop_configured":source.answers.desktop,
        "flatpak_status":if !source.answers.flatpaks {"not-requested"} else if !offline_apps {"no-offline-media"} else {"provisioned"},
        "finish_requested":finish,"finish_receipt":finish_receipt,
        "installed_qualification":false,"installer_runtime":"rust"}),
    )
}
