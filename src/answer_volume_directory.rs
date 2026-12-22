// SPDX-License-Identifier: MIT
//! A known child publication may change timestamps, but never its parent epoch.
use enzimos_platform::{Result, files, mount_identity, require};
use std::{
    fs::File,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};
type Shape = (u64, u64, u32, u32, u32);
fn shape(file: &File, owner: u32) -> Result<Shape> {
    let m = file.metadata()?;
    require(
        m.is_dir() && m.uid() == owner && m.gid() == owner && m.mode() & 0o7777 == 0o700,
        "original private answer receipt parent required",
    )?;
    Ok((m.dev(), m.ino(), m.uid(), m.gid(), m.mode()))
}
pub(super) struct Directory {
    path: PathBuf,
    file: File,
    shape: Shape,
    mount: u64,
    owner: u32,
}
impl Directory {
    pub(super) fn retain(path: &Path, file: File, owner: u32) -> Result<Self> {
        let this = Self {
            path: path.into(),
            shape: shape(&file, owner)?,
            mount: mount_identity::id(file.as_fd(), true)?,
            file,
            owner,
        };
        this.recheck()?;
        Ok(this)
    }
    pub(super) fn recheck(&self) -> Result<()> {
        let named = files::directory(&self.path, Some(self.owner))?;
        require(
            shape(&named, self.owner)? == self.shape
                && shape(&self.file, self.owner)? == self.shape
                && mount_identity::id(named.as_fd(), true)? == self.mount
                && mount_identity::id(self.file.as_fd(), true)? == self.mount,
            "original answer receipt directory changed or replaced",
        )
    }
    pub(super) fn file(&self) -> Result<&File> {
        self.recheck()?;
        Ok(&self.file)
    }
}
