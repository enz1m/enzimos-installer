// SPDX-License-Identifier: MIT
//! Retain the read-only installation medium used by this live boot.
use crate::{
    live_context::{self, MEDIA_FILESYSTEMS, MEDIA_ROOT as ROOT},
    media_manifest,
};
use enzimos_platform::{
    Error, Result, files, json, mount_identity, mountinfo, require, stream_copy,
};
use enzimos_policy::{storage_runtime, topology};
use std::{
    collections::BTreeMap,
    fs::File,
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
};
/// Media directories whose `repo/` is an OSTree sideload repository (one per remote).
pub(crate) const SIDELOAD_DIRECTORIES: [&str; 2] = ["flatpak", "flatpak-enzimos"];
pub(crate) fn member_path(name: &str) -> PathBuf {
    Path::new(ROOT).join("enzimos").join(name)
}

pub struct Media {
    root: File,
    directory: File,
    identity: files::FileIdentity,
    mount: u64,
    row: mountinfo::Row,
    graph: topology::Graph,
    manifest: File,
    manifest_identity: files::FileIdentity,
    bytes: Vec<u8>,
    pub(crate) members: BTreeMap<String, String>,
    pub manifest_sha256: String,
}
impl Media {
    pub fn open() -> Result<Self> {
        live_context::observe()?;
        let rows = storage_runtime::rows()?;
        let root = files::directory(Path::new(ROOT), Some(0))?;
        let normal = mount_identity::id(root.as_fd(), false)?;
        let row = rows
            .iter()
            .find(|r| r.target == ROOT && r.id == normal)
            .ok_or_else(|| Error("live medium mount disappeared".into()))?
            .clone();
        let graph = topology::observe(&[(row.major, row.minor)])?;
        let directory = files::directory(Path::new(ROOT).join("enzimos").as_path(), Some(0))?;
        let mount = mount_identity::id(root.as_fd(), true)?;
        let manifest = files::open_relative(&directory, Path::new("SHA256SUMS"))?;
        let bytes = files::read_file(&manifest, media_manifest::MAX_MANIFEST, Some(0), true)?;
        let this = Self {
            identity: files::identity(&directory.metadata()?),
            manifest_identity: files::identity(&manifest.metadata()?),
            manifest_sha256: json::sha256(&bytes),
            members: media_manifest::parse(&bytes)?,
            root,
            directory,
            mount,
            row,
            graph,
            manifest,
            bytes,
        };
        this.recheck()?;
        Ok(this)
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (fstatfs, fstatvfs).")]
    pub fn recheck(&self) -> Result<()> {
        live_context::observe()?;
        let named = files::directory(Path::new(ROOT), Some(0))?;
        let directory = files::directory(Path::new(ROOT).join("enzimos").as_path(), Some(0))?;
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        let mut attributes: libc::statvfs = unsafe { std::mem::zeroed() };
        require(
            unsafe { libc::fstatfs(self.root.as_raw_fd(), &mut stat) } == 0
                && MEDIA_FILESYSTEMS
                    .iter()
                    .any(|(kind, magic)| self.row.filesystem == *kind && stat.f_type == *magic)
                && unsafe { libc::fstatvfs(self.root.as_raw_fd(), &mut attributes) } == 0
                && attributes.f_flag & libc::ST_RDONLY != 0
                && mount_identity::id(named.as_fd(), true)? == self.mount
                && mount_identity::id(self.root.as_fd(), true)? == self.mount
                && mount_identity::id(self.directory.as_fd(), true)? == self.mount
                && mount_identity::id(directory.as_fd(), true)? == self.mount
                && files::identity(&directory.metadata()?) == self.identity
                && files::identity(&self.directory.metadata()?) == self.identity,
            "retained read-only installation medium changed",
        )?;
        require(
            storage_runtime::rows()?
                .iter()
                .filter(|r| r.target == ROOT)
                .collect::<Vec<_>>()
                == vec![&self.row]
                && topology::observe(&[(self.row.major, self.row.minor)])? == self.graph,
            "installation medium mount or physical disk sequence changed",
        )?;
        let named_manifest = files::open_relative(&self.directory, Path::new("SHA256SUMS"))?;
        require(
            files::identity(&named_manifest.metadata()?) == self.manifest_identity
                && files::identity(&self.manifest.metadata()?) == self.manifest_identity
                && mount_identity::id(named_manifest.as_fd(), true)? == self.mount
                && files::read_file(&self.manifest, media_manifest::MAX_MANIFEST, Some(0), true)?
                    == self.bytes,
            "installation media integrity record changed",
        )
    }
    pub(crate) fn opened(&self, path: &str) -> Result<File> {
        media_manifest::relative(path)?;
        // OSTree sideload repositories legitimately contain relative symlinks.
        // Kernel RESOLVE_BENEATH confines them to that retained repository only.
        let sideload = SIDELOAD_DIRECTORIES.iter().find_map(|directory| {
            path.strip_prefix(directory)
                .and_then(|rest| rest.strip_prefix("/repo/"))
                .map(|relative| (directory, relative))
        });
        let file = if let Some((directory, relative)) = sideload {
            let repo = files::directory(
                Path::new(ROOT)
                    .join("enzimos")
                    .join(directory)
                    .join("repo")
                    .as_path(),
                Some(0),
            )?;
            require(
                mount_identity::id(repo.as_fd(), true)? == self.mount,
                "sideload repository mount differs",
            )?;
            repository_member(&repo, relative)?
        } else {
            files::open_relative(&self.directory, Path::new(path))?
        };
        let m = file.metadata()?;
        require(
            m.is_file()
                && m.uid() == 0
                && m.nlink() == 1
                && m.mode() & 0o022 == 0
                && mount_identity::id(file.as_fd(), true)? == self.mount,
            "unsafe or substituted installation media member",
        )?;
        Ok(file)
    }
    pub fn member(&self, path: &str, max: u64) -> Result<File> {
        self.recheck()?;
        let digest = self
            .members
            .get(path)
            .ok_or_else(|| Error("installation media member absent from manifest".into()))?;
        let file = self.opened(path)?;
        require(
            stream_copy::hash_borrowed(&file, max, Some(0))?.1 == *digest,
            "installation media member digest mismatch",
        )?;
        self.recheck()?;
        Ok(file)
    }
    pub fn read(&self, path: &str, max: usize) -> Result<Vec<u8>> {
        let file = self.member(path, max as u64)?;
        files::read_file(&file, max, Some(0), true)
    }
    pub(crate) fn readonly_binding(&self) -> Result<Option<serde_json::Value>> {
        self.recheck()?;
        // A read-only filesystem mount alone does not exclude writes to its block device.
        for node in self.graph.nodes.values() {
            if !files::read_kernel(&node.path.join("ro"), 16).is_ok_and(|ro| ro == b"1\n") {
                return Ok(None);
            }
        }
        if self
            .graph
            .leaves
            .iter()
            .any(|device| self.graph.nodes[device].disk_sequence.is_none())
        {
            return Ok(None);
        }
        Ok(Some(serde_json::json!({
            "mount": self.mount,
            "device": [self.row.major, self.row.minor],
            "storage": self.graph.json(),
            "directory": self.identity,
            "manifest_inode": self.manifest_identity,
            "manifest_sha256": self.manifest_sha256,
        })))
    }
    pub fn verify_manifest(&self) -> Result<u64> {
        self.verify_manifest_reporting(&mut |_| {})
    }
    /// Reports each progress line's counts as the check reads the medium.
    pub(crate) fn verify_manifest_reporting(
        &self,
        report: &mut dyn FnMut(Progress),
    ) -> Result<u64> {
        self.recheck()?;
        // The system image is most of the medium, so progress follows bytes read.
        let mut sizes = Vec::with_capacity(self.members.len());
        for path in self.members.keys() {
            sizes.push(self.opened(path)?.metadata()?.len());
        }
        let mut progress = Progress {
            files: 0,
            count: self.members.len(),
            bytes: 0,
            total: sizes
                .iter()
                .fold(0u64, |sum, size| sum.saturating_add(*size)),
        };
        let mut reported = 0u64;
        let mut emit = |progress: Progress| {
            eprintln!("    {}", progress.line());
            report(progress);
        };
        let mut checked = 0u64;
        for (index, (path, digest)) in self.members.iter().enumerate() {
            if index > 0 && index % 100 == 0 {
                progress.files = index;
                progress.bytes = checked;
                reported = checked;
                emit(progress);
            }
            let file = self.opened(path)?;
            let (bytes, actual) = hash_reporting(&file, 16 * 1024u64 * 1024 * 1024, &mut |read| {
                let bytes = checked.saturating_add(read);
                if bytes.saturating_sub(reported) >= REPORT_BYTES {
                    progress.files = index;
                    progress.bytes = bytes.min(progress.total);
                    reported = bytes;
                    emit(progress);
                }
            })?;
            checked = checked
                .checked_add(bytes)
                .ok_or_else(|| Error("installation media byte overflow".into()))?;
            require(
                checked <= 256 * 1024u64 * 1024 * 1024 && actual == *digest,
                "installation media manifest digest or total byte bound",
            )?;
        }
        self.recheck()?;
        Ok(checked)
    }
    pub fn physical_leaves(&self) -> &std::collections::BTreeSet<topology::Device> {
        &self.graph.leaves
    }
    pub(crate) fn descriptor(&self) -> &File {
        &self.directory
    }
    /// The sideload repository under one of [`SIDELOAD_DIRECTORIES`].
    pub(crate) fn repository(&self, directory: &str) -> Result<File> {
        self.recheck()?;
        require(
            SIDELOAD_DIRECTORIES.contains(&directory),
            "unregistered sideload repository",
        )?;
        let repo = files::directory_relative(
            &self.directory,
            &Path::new(directory).join("repo"),
            Some(0),
        )?;
        require(
            mount_identity::id(repo.as_fd(), true)? == self.mount,
            "original sideload repository mount differs",
        )?;
        Ok(repo)
    }
}
/// Permit repository-relative symlinks, but forbid escapes, magic links and
/// crossing even a bind mount. Failure has no path-based fallback.
#[allow(unsafe_code, reason = "Linux syscall ABI (syscall).")]
pub fn repository_member(repo: &File, relative: &str) -> Result<File> {
    media_manifest::relative(relative)?;
    require(
        repo.metadata()?.is_dir(),
        "repository directory descriptor required",
    )?;
    let name =
        std::ffi::CString::new(relative).map_err(|_| Error("repository member encoding".into()))?;
    #[repr(C)]
    struct How {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = How {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64,
        mode: 0,
        resolve: 0x08 | 0x02 | 0x01,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            repo.as_raw_fd(),
            name.as_ptr(),
            &how,
            std::mem::size_of::<How>(),
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let file = unsafe { File::from_raw_fd(fd as i32) };
    require(
        file.metadata()?.is_file(),
        "regular repository member required",
    )?;
    Ok(file)
}

/// Bytes read between progress lines inside a large member.
const REPORT_BYTES: u64 = 64 * 1024 * 1024;

/// Counts reported while the manifest check reads the medium.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Progress {
    pub(crate) files: usize,
    pub(crate) count: usize,
    pub(crate) bytes: u64,
    pub(crate) total: u64,
}

impl Progress {
    /// The detail line the installer reads; the file count stays its prefix.
    pub(crate) fn line(self) -> String {
        format!(
            "checked {}/{} files, {}/{} bytes on the medium",
            self.files, self.count, self.bytes, self.total
        )
    }
}

/// [`stream_copy::hash_borrowed`] with the same descriptor checks, reporting
/// the bytes read so far after each chunk.
fn hash_reporting(file: &File, max: u64, read: &mut dyn FnMut(u64)) -> Result<(u64, String)> {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::FileExt;
    let before = file.metadata()?;
    require(
        before.is_file()
            && before.nlink() == 1
            && before.len() <= max
            && before.uid() == 0
            && before.mode() & 0o022 == 0,
        "unsafe borrowed manifest file",
    )?;
    let mut sum = Sha256::new();
    let mut offset = 0u64;
    let mut buffer = vec![0; 4 * 1024 * 1024];
    loop {
        let count = file.read_at(&mut buffer, offset)?;
        if count == 0 {
            break;
        }
        offset = offset
            .checked_add(count as u64)
            .ok_or_else(|| Error("manifest hash byte overflow".into()))?;
        require(offset <= before.len(), "manifest file grew")?;
        sum.update(&buffer[..count]);
        read(offset);
    }
    require(
        offset == before.len() && files::identity(&before) == files::identity(&file.metadata()?),
        "manifest file changed while hashing",
    )?;
    Ok((offset, format!("{:x}", sum.finalize())))
}
