// SPDX-License-Identifier: MIT
//! Reviewed UEFI allocation, retaining the original disk, lock and signed media.
use crate::{
    allocation, answer_source::Source, answers::Partition, install_session::Session,
    media_packages::Admitted,
};
use enzimos_platform::{Error, Result, files, json, process, require};
use serde_json::{Value, json as value};
use std::{path::Path, time::Duration};
fn number(v: &Value) -> Result<u64> {
    v.as_u64()
        .ok_or_else(|| Error("alongside geometry missing".into()))
}
fn text(v: &Value) -> Result<&str> {
    v.as_str()
        .ok_or_else(|| Error("alongside text missing".into()))
}
fn random_guid() -> Result<String> {
    let s = files::random_hex(16)?;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    ))
}
fn table(source: &Source, session: &Session) -> Result<Value> {
    session.recheck(source)?;
    let output = process::run(
        "/usr/bin/sfdisk",
        &["--json", session.disk().path.to_str().unwrap()],
        &[],
        Duration::from_secs(30),
        2 * 1024 * 1024,
    )?;
    require(output.status.success(), "alongside GPT readback failed")?;
    session.recheck(source)?;
    Ok(json::decode(&output.stdout, 2 * 1024 * 1024)?["partitiontable"].clone())
}
#[derive(Clone, Copy)]
enum GptOperation<'a> {
    Preview(&'a Value),
    Write,
}
impl GptOperation<'_> {
    fn role(self, args: &[&str]) -> Result<&'static str> {
        let previews = args.iter().filter(|arg| **arg == "--no-act").count();
        require(
            previews == usize::from(matches!(self, Self::Preview(_))),
            "GPT operation and preview argument differ",
        )?;
        Ok(match self {
            Self::Preview(_) => "gpt-preview-device-events",
            Self::Write => "whole-disk-gpt",
        })
    }
}
// Normalize the inherited descriptor spelling because receipts can shift its number between reads.
fn descriptor_labels(mut table: Value) -> Result<Value> {
    let alias = text(&table["device"])?.to_owned();
    let fd = alias
        .strip_prefix("/proc/self/fd/")
        .ok_or_else(|| Error("GPT original descriptor label missing".into()))?;
    let number = fd
        .parse::<u32>()
        .map_err(|_| Error("GPT descriptor number invalid".into()))?;
    require(
        number >= 64 && fd == number.to_string(),
        "GPT descriptor number not canonical",
    )?;
    let rows = table["partitions"]
        .as_array_mut()
        .ok_or_else(|| Error("GPT partitions missing".into()))?;
    let mut seen = std::collections::BTreeSet::new();
    for row in rows {
        let number = allocation::partition_number(&alias, text(&row["node"])?)?;
        require(seen.insert(number), "GPT duplicate partition number")?;
        row["node"] = value!(format!("original-partition:{number}"));
    }
    table["device"] = value!("original-device");
    Ok(table)
}
fn pinned_table(session: &Session) -> Result<Value> {
    let output = process::run_with_fds(
        "/usr/bin/sfdisk",
        &["--json", "@fd:0"],
        &[],
        Duration::from_secs(30),
        2 * 1024 * 1024,
        &[session.disk().descriptor()],
    )?;
    require(output.status.success(), "original GPT readback failed")?;
    descriptor_labels(json::decode(&output.stdout, 2 * 1024 * 1024)?["partitiontable"].clone())
}
fn gpt(
    source: &Source,
    media: &Admitted,
    session: &Session,
    args: &[&str],
    input: &[u8],
    operation: GptOperation<'_>,
) -> Result<()> {
    let role = operation.role(args)?;
    session.recheck(source)?;
    media.recheck()?;
    session.disk().idle()?;
    let preview = if let GptOperation::Preview(plan) = operation {
        let before = pinned_table(session)?;
        let (path, boot) = crate::erase::receipt_path(session.disk())?;
        // A crash or uncertain readback must still block another attempt.
        let guard = allocation::Journal::create(
            &path,
            &value!({"schema":1,"state":"preview","boot":boot,"plan":plan}),
        )?;
        Some((before, guard))
    } else {
        None
    };
    // Even sfdisk --no-act can refresh udev timestamps. Verify GPT bytes before settling the epoch.
    let epoch = session.disk().begin_write(role)?;
    let output = process::run_with_fds(
        "/usr/bin/sfdisk",
        args,
        input,
        Duration::from_secs(120),
        65536,
        &[session.disk().descriptor()],
    )?;
    if preview.is_none() {
        require(
            output.status.success(),
            "alongside GPT tool failed; no replay allowed",
        )?;
    }
    let epoch = epoch.settle()?;
    if let Some((before, _)) = &preview {
        require(
            pinned_table(session)? == *before,
            "GPT preview changed original table",
        )?;
        epoch.checkpoint()?;
    }
    source.recheck()?;
    media.recheck()?;
    session.disk().observed_write(epoch)?;
    session.recheck(source)?;
    media.recheck()?;
    if let Some((_, guard)) = preview {
        guard.finish_preview(output.status.success())?;
    }
    Ok(())
}
fn settle(source: &Source, session: &Session) -> Result<()> {
    let output = process::run(
        "/usr/bin/udevadm",
        &["settle", "--timeout=30"],
        &[],
        Duration::from_secs(35),
        65536,
    )?;
    require(
        output.status.success(),
        "alongside partition discovery failed",
    )?;
    session.recheck(source)?;
    session.disk().idle().map(|_| ())
}
pub(crate) fn check_target(source: &Source, media: &Admitted, session: &Session) -> Result<Value> {
    session.recheck(source)?;
    media.recheck()?;
    session.disk().idle()?;
    require(
        source.answers.partition == Partition::Alongside
            && source.boot_security.receipt()?["firmware"]["uefi"] == true,
        "alongside allocation requires reviewed UEFI answers",
    )?;
    require(
        !media
            .media
            .physical_leaves()
            .contains(&session.disk().number),
        "installation medium cannot be the alongside target",
    )?;
    let inspected = crate::partition::inspect(session.disk().path.to_str().unwrap())?;
    let id = source
        .answers
        .partition_plan
        .as_deref()
        .ok_or_else(|| Error("alongside reviewed plan missing".into()))?;
    let review = inspected["plans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id)
        .ok_or_else(|| Error("alongside disk layout changed after review".into()))?;
    let region_bytes = number(&review["sector"])?
        .checked_mul(number(&review["size"])?)
        .ok_or_else(|| Error("alongside geometry overflow".into()))?;
    crate::install_capacity::check(region_bytes, media, &source.answers)?;
    Ok(review.clone())
}

pub(crate) struct Preview {
    plan: Value,
    script: String,
}

// Retain the exact script across the write boundary, including the new GUIDs.
pub(crate) fn preview(source: &Source, media: &Admitted, session: &Session) -> Result<Preview> {
    let review = check_target(source, media, session)?;
    let before = crate::partition::observe(session.disk().path.to_str().unwrap())?;
    let plan = allocation::alongside_plan(
        &before,
        &review,
        &session.disk().observation()?,
        &[random_guid()?, random_guid()?],
    )?;
    require(
        plan["sector"] == session.disk().sector_size()?,
        "reviewed alongside kernel sector changed",
    )?;
    files::ensure_directory(Path::new("/run/enzimos-install-native"), 0o700, 0)?;
    let script = allocation::append_script(&plan)?;
    gpt(
        source,
        media,
        session,
        &[
            "--no-act",
            "--append",
            "--wipe",
            "never",
            "--wipe-partitions",
            "never",
            "@fd:0",
        ],
        script.as_bytes(),
        GptOperation::Preview(&plan),
    )?;
    Ok(Preview { plan, script })
}

pub(crate) fn apply(
    source: &Source,
    media: &Admitted,
    session: &Session,
    preview: Preview,
) -> Result<Value> {
    let Preview { plan, script } = preview;
    require(
        check_target(source, media, session)? == plan["review"],
        "alongside plan changed after preview",
    )?;
    let dump = process::run_with_fds(
        "/usr/bin/sfdisk",
        &["--dump", "@fd:0"],
        &[],
        Duration::from_secs(30),
        65536,
        &[session.disk().descriptor()],
    )?;
    require(dump.status.success(), "alongside original GPT dump failed")?;
    session.recheck(source)?;
    media.recheck()?;
    require(
        crate::partition::observe(session.disk().path.to_str().unwrap())? == plan["before"],
        "alongside observation changed before intent",
    )?;
    let (path, boot) = crate::erase::receipt_path(session.disk())?;
    let directory = Path::new("/run/enzimos-install-native");
    files::ensure_directory(directory, 0o700, 0)?;
    // The stable boot/disk key excludes every previous mode and uncertain
    // attempt. The exact original dump is retained before changing the table.
    files::atomic_bounded(
        &path.with_extension("sfdisk"),
        &dump.stdout,
        0o600,
        Some(0),
        false,
        65536,
    )?;
    let mut body = value!({"schema":1,"state":"started","boot":boot,"disk":session.disk().observation()?,"plan":plan});
    let mut journal = allocation::Journal::create(&path, &body)?;
    let attempt = (|| {
        journal.recheck()?;
        session.recheck(source)?;
        media.recheck()?;
        journal.recheck()?;
        gpt(
            source,
            media,
            session,
            &[
                "--append",
                "--wipe",
                "never",
                "--wipe-partitions",
                "never",
                "@fd:0",
            ],
            script.as_bytes(),
            GptOperation::Write,
        )?;
        settle(source, session)?;
        let result = allocation::verify(&plan, &table(source, session)?)?;
        session.recheck(source)?;
        media.recheck()?;
        Ok(result)
    })();
    match &attempt {
        Ok(result) => {
            body["disk"] = session.disk().observation()?;
            body["state"] = value!("partitioned");
            body["result"] = result.clone();
        }
        Err(_) => body["state"] = value!("uncertain"),
    };
    journal.replace(&body)?;
    attempt
}

#[cfg(test)]
mod descriptor_tests {
    use super::*;
    fn table(fd: u32) -> Value {
        value!({"device":format!("/proc/self/fd/{fd}"),"label":"gpt","id":"same","partitions":[{"node":format!("/proc/self/fd/{fd}p1"),"start":2048,"size":100,"uuid":"same"}]})
    }
    #[test]
    fn inherited_descriptor_spelling_changes_do_not_change_gpt_geometry() {
        assert_eq!(
            descriptor_labels(table(64)).unwrap(),
            descriptor_labels(table(70)).unwrap()
        );
        let mut changed = table(70);
        changed["partitions"][0]["size"] = value!(101);
        assert_ne!(
            descriptor_labels(table(64)).unwrap(),
            descriptor_labels(changed).unwrap()
        );
        for label in ["/dev/vda1", "/proc/self/fd/65p1", "/proc/self/fd/64p01"] {
            let mut invalid = table(64);
            invalid["partitions"][0]["node"] = value!(label);
            assert!(descriptor_labels(invalid).is_err());
        }
        let mut duplicate = table(64);
        let row = duplicate["partitions"][0].clone();
        duplicate["partitions"].as_array_mut().unwrap().push(row);
        assert!(descriptor_labels(duplicate).is_err());
        assert!(descriptor_labels(table(3)).is_err());
    }
}
