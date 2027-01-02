// SPDX-License-Identifier: MIT
//! Boot layout comes from the signed live image, never from the target disk.
use crate::{allocation, answer_source::Source, disk_guard::Disk, erase, media_packages::Admitted};
use enzimos_platform::{Error, Result, files, json, process, require};
use serde_json::{Value, json as value};
use std::{path::Path, sync::LazyLock, time::Duration};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    Pc,
    Googlebook,
}
use Profile::*;

// The board's authenticated initramfs publishes the profile after verifying
// the payload. Unknown or unreadable profiles must not select PC erase.
pub(crate) fn profile() -> Result<Profile> {
    static PROFILE: LazyLock<Result<Profile>> = LazyLock::new(|| {
        let path = Path::new("/usr/lib/enzimos-lapis/installer-profile");
        match path.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Pc),
            Err(error) => return Err(error.into()),
            Ok(_) => (),
        }
        require(
            files::read(path, 64, Some(0), true)? == b"googlebook-v1\n",
            "unsupported installer profile",
        )?;
        Ok(Googlebook)
    });
    PROFILE.as_ref().copied().map_err(|e| Error(e.to_string()))
}

pub(crate) fn helper(stage: &str, disk: &Disk, sequence: u64, luks: &str) -> Result<()> {
    require(
        profile()? == Googlebook,
        "board operation outside board media",
    )?;
    let output = process::run(
        "/usr/bin/python3",
        &[
            "-Es",
            "/usr/lib/enzimos-lapis/install.py",
            stage,
            disk.path.to_str().unwrap(),
            &sequence.to_string(),
            luks,
        ],
        &[],
        Duration::from_secs(900),
        1024 * 1024,
    )?;
    require(
        output.status.success(),
        &process::refusal("/usr/lib/enzimos-lapis/install.py", &output),
    )
}

pub(crate) fn partition(source: &Source, media: &Admitted, disk: &Disk) -> Result<Value> {
    let (path, boot) = erase::receipt_path(disk)?;
    let mut body =
        value!({"schema":1,"state":"started","boot":boot,"disk":disk.observation()?,"plan":null});
    let mut journal = allocation::Journal::create(&path, &body)?;
    source.recheck()?;
    media.recheck()?;
    disk.idle()?;
    let sequence = disk.sequence()?;
    let write = disk.begin_write("whole-disk-gpt")?;
    helper("allocate", disk, sequence, "")?;
    disk.observed_write(write.settle()?)?;
    disk.idle()?;
    source.recheck()?;
    let output = process::run(
        "/usr/bin/sfdisk",
        &["--json", disk.path.to_str().unwrap()],
        &[],
        Duration::from_secs(30),
        allocation::MAX_RECEIPT,
    )?;
    require(output.status.success(), "Googlebook GPT readback failed")?;
    let table = &json::decode(&output.stdout, allocation::MAX_RECEIPT)?["partitiontable"];
    let plan = value!({"schema":3,"disk":disk.path,"bytes":disk.bytes,"sector":disk.sector_size()?,"table":table});
    validate(&plan, &disk.observation()?)?;
    let result = verify(&plan, table)?;
    body["disk"] = disk.observation()?;
    body["state"] = value!("partitioned");
    body["plan"] = plan;
    body["result"] = result.clone();
    journal.replace(&body)?;
    Ok(result)
}
pub(crate) fn validate(plan: &Value, disk: &Value) -> Result<()> {
    let table = &plan["table"];
    require(
        plan["schema"] == 3
            && plan["disk"] == disk["path"]
            && plan["bytes"] == disk["bytes"]
            && plan["sector"] == 512
            && table["device"] == plan["disk"]
            && table["label"] == "gpt"
            && table["unit"] == "sectors"
            && table["sectorsize"] == 512,
        "Googlebook disk geometry changed",
    )?;
    verify(plan, table).map(|_| ())
}
pub(crate) fn verify(plan: &Value, table: &Value) -> Result<Value> {
    require(plan["table"] == *table, "Googlebook GPT changed")?;
    let root = &table["partitions"][0];
    require(
        root["name"] == "userdata"
            && json::string(&root["type"])?
                .eq_ignore_ascii_case("0fc63daf-8483-4772-8e79-3d69d8477de4")
            && root["size"]
                .as_u64()
                .is_some_and(|s| s >= 134217728 && s <= u64::MAX / 512)
            && allocation::partition_number(
                json::string(&plan["disk"])?,
                json::string(&root["node"])?,
            )? == 1,
        "Googlebook data partition changed",
    )?;
    Ok(value!({"plan":plan,"root":root["node"]}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_reviewed_userdata_partition_can_be_formatted() {
        let disk = value!({"path":"/dev/nvme0n1","bytes":512110190592_u64});
        let table = value!({"device":disk["path"],"label":"gpt","unit":"sectors","sectorsize":512,
            "partitions":[{"name":"userdata","node":"/dev/nvme0n1p1","type":"0FC63DAF-8483-4772-8E79-3D69D8477DE4","size":134217728}]});
        let mut plan = value!({"schema":3,"disk":disk["path"],"bytes":disk["bytes"],"sector":512,"table":table});
        assert!(validate(&plan, &disk).is_ok());
        assert!(allocation::validate(&plan, &disk).is_err()); // PC media
        for path in ["/dev/nvme0n1p2", "/dev/nvme1n1p1"] {
            plan["table"]["partitions"][0]["node"] = value!(path);
            assert!(validate(&plan, &disk).is_err());
            assert!(verify(&plan, &table).is_err());
        }
    }
}
