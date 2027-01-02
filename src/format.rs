// SPDX-License-Identifier: MIT
//! Format only the exact partitions from this boot's successful native erase.
use crate::platform::{Profile::*, profile};
use crate::{answer_source::Source, disk_guard::Disk, erase, recovery_key};
use enzimos_platform::{Error, Result, files, json, memfile, mount_identity, process, require};
use enzimos_policy::{block, topology};
use serde_json::{Value, json as value};
use std::{
    collections::BTreeSet,
    fs::File,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
    time::Duration,
};
pub(crate) struct PartitionFile {
    file: File,
    path: PathBuf,
    epoch: std::sync::Arc<crate::device_epoch::Epoch>,
    mount: u64,
    observation: Value,
    graph: topology::Graph,
}
impl PartitionFile {
    #[allow(unsafe_code, reason = "Linux syscall ABI (major, minor, openat).")]
    pub(crate) fn open(disk: &Disk, path: &str, number: u32, bytes: u64) -> Result<Self> {
        crate::answers::disk_path(path)?;
        let path = PathBuf::from(path);
        require(
            path.parent() == Some(Path::new("/dev")),
            "canonical new partition required",
        )?;
        let parent = files::directory(Path::new("/dev"), Some(0))?;
        let name = std::ffi::CString::new(path.file_name().unwrap().as_encoded_bytes()).unwrap();
        let raw = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        require(raw >= 0, "new partition unavailable")?;
        let file = unsafe { File::from_raw_fd(raw) };
        let observation = block::observe(file.as_fd())?;
        require(
            observation["bytes"] == bytes && observation["read_only"] == false,
            "new partition size or access changed",
        )?;
        let metadata = file.metadata()?;
        let dev = (libc::major(metadata.rdev()), libc::minor(metadata.rdev()));
        let graph = topology::observe(&[dev])?;
        require(
            graph.leaves == BTreeSet::from([disk.number])
                && graph.nodes[&dev].dependencies == [disk.number],
            "new partition physical ancestry changed",
        )?;
        let partn = files::read_kernel(&graph.nodes[&dev].path.join("partition"), 4096)?;
        require(
            std::str::from_utf8(&partn).is_ok_and(|s| s.trim() == number.to_string()),
            "new partition kernel number changed",
        )?;
        let this = Self {
            mount: mount_identity::id(file.as_fd(), true)?,
            epoch: crate::device_epoch::Epoch::capture(&file)?,
            file,
            path,
            observation,
            graph,
        };
        this.recheck(disk)?;
        Ok(this)
    }
    pub(crate) fn recheck(&self, disk: &Disk) -> Result<()> {
        disk.idle()?;
        self.identity(disk)
    }
    pub(crate) fn identity(&self, disk: &Disk) -> Result<()> {
        disk.recheck()?;
        self.original_identity()
    }
    pub(crate) fn original_identity(&self) -> Result<()> {
        self.identity_with_write(None)
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (major, minor, openat).")]
    pub(crate) fn identity_with_write(
        &self,
        write: Option<&crate::device_epoch::Write>,
    ) -> Result<()> {
        let inode = if let Some(write) = write {
            write.for_epoch(&self.epoch)?;
            write.checkpoint()?;
            files::identity(&self.file.metadata()?)
        } else {
            self.epoch.recheck()?;
            self.epoch.snapshot()?
        };
        let named = std::fs::symlink_metadata(&self.path)?;
        let parent = files::directory(Path::new("/dev"), Some(0))?;
        let name =
            std::ffi::CString::new(self.path.file_name().unwrap().as_encoded_bytes()).unwrap();
        let raw = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        require(raw >= 0, "new partition path disappeared")?;
        let named_file = unsafe { File::from_raw_fd(raw) };
        require(
            files::identity(&named) == inode
                && files::identity(&named_file.metadata()?) == inode
                && mount_identity::id(named_file.as_fd(), true)? == self.mount
                && files::identity(&self.file.metadata()?) == inode
                && block::observe(self.file.as_fd())? == self.observation
                && mount_identity::id(self.file.as_fd(), true)? == self.mount,
            "new partition inode or media changed",
        )?;
        let dev = (libc::major(named.rdev()), libc::minor(named.rdev()));
        require(
            topology::observe(&[dev])? == self.graph,
            "new partition ancestry changed",
        )
    }
    pub(crate) fn descriptor(&self) -> std::os::fd::BorrowedFd<'_> {
        self.file.as_fd()
    }
    pub(crate) fn number(&self) -> Result<(u32, u32)> {
        let m = self.file.metadata()?;
        Ok((libc::major(m.rdev()), libc::minor(m.rdev())))
    }
    pub(crate) fn begin_write(&self, role: &'static str) -> Result<crate::device_epoch::Write> {
        self.epoch.begin(role)
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (openat).")]
    pub(crate) fn observed_write(&self, write: crate::device_epoch::Write) -> Result<()> {
        write.for_epoch(&self.epoch)?;
        let parent = files::directory(Path::new("/dev"), Some(0))?;
        let leaf =
            std::ffi::CString::new(self.path.file_name().unwrap().as_encoded_bytes()).unwrap();
        let raw = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                leaf.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        require(raw >= 0, "original written partition name unavailable")?;
        let named = unsafe { File::from_raw_fd(raw) };
        let dev = self.number()?;
        require(
            topology::observe(&[dev])? == self.graph,
            "written partition kernel sequence or physical ancestry changed",
        )?;
        write.observed(&named)
    }
    pub(crate) fn run(
        &self,
        source: &Source,
        disk: &Disk,
        program: &str,
        args: &[&str],
        input: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        self.run_with_descriptors(source, disk, program, args, input, timeout, &[])
    }
    fn run_with_descriptors(
        &self,
        source: &Source,
        disk: &Disk,
        program: &str,
        args: &[&str],
        input: &[u8],
        timeout: Duration,
        extra: &[std::os::fd::BorrowedFd<'_>],
    ) -> Result<Vec<u8>> {
        source.recheck()?;
        self.recheck(disk)?;
        let write = match program {
            "/usr/bin/wipefs" | "/usr/bin/mkfs.fat" | "/usr/bin/mkfs.btrfs" => {
                Some(self.epoch.begin("partition-format")?)
            }
            "/usr/bin/cryptsetup"
                if matches!(
                    args.first().copied(),
                    Some("luksFormat" | "luksAddKey" | "token")
                ) =>
            {
                Some(self.epoch.begin("partition-format")?)
            }
            "/usr/bin/cryptsetup" if args.first() == Some(&"open") => None,
            "/usr/bin/blkid" => None,
            _ => return Err(Error("partition tool outside closed role registry".into())),
        };
        let mut descriptors = vec![self.file.as_fd()];
        descriptors.extend_from_slice(extra);
        let output = process::run_with_fds(program, args, input, timeout, 65536, &descriptors)?;
        require(
            output.status.success(),
            "partition tool failed; this attempt cannot be replayed",
        )?;
        if let Some(write) = write {
            let write = write.settle()?;
            source.recheck()?;
            disk.recheck()?;
            self.observed_write(write)?;
        }
        self.recheck(disk)?;
        source.recheck()?;
        Ok(output.stdout)
    }

    fn install_recovery_key(
        &self,
        source: &Source,
        disk: &Disk,
        password: &[u8],
        recovery: &[u8],
    ) -> Result<()> {
        let old_key = memfile::sealed("enzimos-existing-unlock", password)?;
        let new_key = memfile::sealed("enzimos-recovery-unlock", recovery)?;
        self.run_with_descriptors(
            source,
            disk,
            "/usr/bin/cryptsetup",
            &[
                "luksAddKey",
                "--batch-mode",
                "--key-file",
                "@fd:1",
                "--new-keyfile",
                "@fd:2",
                "--new-key-slot",
                "1",
                "@fd:0",
            ],
            &[],
            Duration::from_secs(600),
            &[old_key.as_fd(), new_key.as_fd()],
        )?;
        self.run(
            source,
            disk,
            "/usr/bin/cryptsetup",
            &["token", "import", "--json-file", "-", "@fd:0"],
            recovery_key::TOKEN,
            Duration::from_secs(60),
        )?;
        self.run(
            source,
            disk,
            "/usr/bin/cryptsetup",
            &[
                "open",
                "--type",
                "luks2",
                "--test-passphrase",
                "--key-slot",
                "1",
                "--key-file",
                "-",
                "@fd:0",
            ],
            recovery,
            Duration::from_secs(120),
        )?;
        Ok(())
    }
}
pub fn admitted_receipt<'a>(body: &'a Value, boot: &str, disk: &Value) -> Result<&'a Value> {
    json::fields(body, "schema state boot disk plan result")?;
    require(
        body["schema"] == 1
            && body["state"] == "partitioned"
            && body["boot"] == boot
            && body["disk"] == *disk,
        "formatting requires this boot's unattempted native allocation",
    )?;
    let plan = &body["plan"];
    crate::allocation::validate(plan, disk)?;
    require(
        body["result"]["plan"] == *plan,
        "allocation result was altered",
    )?;
    Ok(plan)
}
fn open_esp(disk: &Disk, result: &Value, sector: u64) -> Result<Option<PartitionFile>> {
    match profile()? {
        Pc => Ok(Some(PartitionFile::open(
            disk,
            result["esp"].as_str().unwrap(),
            crate::allocation::number(&result["plan"], 1)?,
            result["plan"]["partitions"][1]["size"].as_u64().unwrap() * sector,
        )?)),
        Googlebook => Ok(None),
    }
}
fn open_root(disk: &Disk, result: &Value, sector: u64) -> Result<PartitionFile> {
    let plan = &result["plan"];
    let (n, size) = match profile()? {
        Pc => (
            crate::allocation::number(plan, 2)?,
            plan["partitions"][2]["size"].as_u64().unwrap(),
        ),
        Googlebook => (1, plan["table"]["partitions"][0]["size"].as_u64().unwrap()),
    };
    PartitionFile::open(disk, result["root"].as_str().unwrap(), n, size * sector)
}
// Keep the root and ESP descriptors alive together until this phase closes.
// Reopen and probe both against the original receipt at every handoff.
pub(crate) fn open_formatted(
    source: &Source,
    disk: &Disk,
    formatted: &Value,
    changed: &str,
) -> Result<(PartitionFile, Option<PartitionFile>)> {
    let sector = formatted["plan"]["sector"].as_u64().unwrap();
    let root = open_root(disk, formatted, sector)?;
    let esp = open_esp(disk, formatted, sector)?;
    for (partition, key, kind) in [(
        &root,
        "root_filesystem",
        if source.answers.encrypted {
            "crypto_LUKS"
        } else {
            "btrfs"
        },
    )]
    .into_iter()
    .chain(esp.iter().map(|e| (e, "esp_filesystem", "vfat")))
    {
        let bytes = partition.run(
            source,
            disk,
            "/usr/bin/blkid",
            &["--probe", "--output", "export", "@fd:0"],
            &[],
            Duration::from_secs(30),
        )?;
        require(filesystem(&bytes, kind)? == formatted[key], changed)?;
    }
    Ok((root, esp))
}

fn format_esp(source: &Source, disk: &Disk, esp: &PartitionFile) -> Result<()> {
    esp.run(
        source,
        disk,
        "/usr/bin/wipefs",
        &["--all", "--force", "@fd:0"],
        &[],
        Duration::from_secs(60),
    )?;
    esp.run(
        source,
        disk,
        "/usr/bin/mkfs.fat",
        &["-F", "32", "-n", "ENZIMOS_ESP", "@fd:0"],
        &[],
        Duration::from_secs(120),
    )?;
    Ok(())
}

pub fn apply(source: &Source) -> Result<Value> {
    let session = crate::install_session::Session::open(source)?;
    apply_session(source, &session)
}
pub(crate) fn apply_session(
    source: &Source,
    session: &crate::install_session::Session,
) -> Result<Value> {
    session.recheck(source)?;
    let disk = session.disk();
    let (path, boot) = erase::receipt_path(disk)?;
    let mut allocation_journal = crate::allocation::Journal::open(&path)?;
    let bytes = files::read(&path, crate::allocation::MAX_RECEIPT, Some(0), true)?;
    let mut receipt = allocation_journal.body()?;
    require(
        json::canonical(&receipt)? == bytes,
        "allocation journal byte binding differs",
    )?;
    let plan = admitted_receipt(&receipt, &boot, &disk.observation()?)?.clone();
    crate::allocation::mode(&plan, source.answers.partition)?;
    require(
        plan["sector"] == disk.sector_size()?,
        "allocation sector changed",
    )?;
    let output = process::run(
        "/usr/bin/sfdisk",
        &["--json", disk.path.to_str().unwrap()],
        &[],
        Duration::from_secs(30),
        2 * 1024 * 1024,
    )?;
    require(output.status.success(), "allocation GPT readback failed")?;
    let table = json::decode(&output.stdout, 2 * 1024 * 1024)?;
    let result = crate::allocation::verify(&plan, &table["partitiontable"])?;
    require(
        result == receipt["result"],
        "allocation paths or geometry changed",
    )?;
    let sector = plan["sector"].as_u64().unwrap();
    let esp = open_esp(disk, &result, sector)?;
    let root = open_root(disk, &result, sector)?;
    session.recheck(source)?;
    if let Some(e) = &esp {
        e.recheck(disk)?;
    }
    root.recheck(disk)?;
    require(
        files::read(&path, crate::allocation::MAX_RECEIPT, Some(0), true)? == bytes,
        "allocation receipt changed",
    )?;
    receipt["state"] = value!("formatting");
    receipt["encrypted"] = value!(source.answers.encrypted);
    allocation_journal.replace(&receipt)?;
    let attempt = (|| {
        if let Some(e) = &esp {
            format_esp(source, disk, e)?;
        }
        root.run(
            source,
            disk,
            "/usr/bin/wipefs",
            &["--all", "--force", "@fd:0"],
            &[],
            Duration::from_secs(60),
        )?;
        let root_type = if source.answers.encrypted {
            let password = source
                .answers
                .passphrase
                .as_ref()
                .ok_or_else(|| Error("encryption passphrase missing".into()))?;
            root.run(
                source,
                disk,
                "/usr/bin/cryptsetup",
                &[
                    "luksFormat",
                    "--type",
                    "luks2",
                    "--pbkdf",
                    "argon2id",
                    "--batch-mode",
                    "--key-file",
                    "-",
                    "@fd:0",
                ],
                password.as_bytes(),
                Duration::from_secs(600),
            )?;
            if let Some(recovery) = &source.answers.recovery_key {
                root.install_recovery_key(source, disk, password.as_bytes(), recovery.as_bytes())?;
            }
            "crypto_LUKS"
        } else {
            root.run(
                source,
                disk,
                "/usr/bin/mkfs.btrfs",
                &["--force", "--label", "ENZIMOS_ROOT", "@fd:0"],
                &[],
                Duration::from_secs(120),
            )?;
            "btrfs"
        };
        let mut formatted = result.clone();
        for (label, partition, kind) in esp
            .iter()
            .map(|e| ("esp", e, "vfat"))
            .chain([("root", &root, root_type)])
        {
            let output = partition.run(
                source,
                disk,
                "/usr/bin/blkid",
                &["--probe", "--output", "export", "@fd:0"],
                &[],
                Duration::from_secs(30),
            )?;
            let info = filesystem(&output, kind)?;
            formatted[format!("{label}_filesystem")] = info;
        }
        Ok(formatted)
    })();
    match &attempt {
        Ok(result) => {
            receipt["state"] = value!("formatted");
            receipt["formatted"] = result.clone();
        }
        Err(_) => receipt["state"] = value!("uncertain"),
    }
    allocation_journal.replace(&receipt)?;
    attempt
}
pub fn filesystem(bytes: &[u8], expected: &str) -> Result<Value> {
    require(bytes.len() <= 65536, "formatted filesystem response bound")?;
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error("formatted filesystem response encoding".into()))?;
    let mut fields = std::collections::BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| Error("formatted filesystem response shape".into()))?;
        require(
            fields.len() < 32
                && key.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                && !value.chars().any(char::is_control)
                && fields.insert(key, value).is_none(),
            "duplicate or invalid formatted filesystem field",
        )?;
    }
    require(
        fields.get("TYPE") == Some(&expected),
        "formatted filesystem type differs",
    )?;
    let uuid = fields
        .get("UUID")
        .ok_or_else(|| Error("formatted filesystem UUID missing".into()))?;
    if expected == "vfat" {
        enzimos_policy::recovery_records::fat_uuid(uuid)?;
    } else {
        enzimos_policy::identity::uuid(uuid)?;
    }
    Ok(value!({"type":expected,"uuid":uuid}))
}
