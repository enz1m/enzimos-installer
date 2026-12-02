// SPDX-License-Identifier: MIT
//! Share the manifest pass within one live boot for block-level read-only media.
use crate::media_source::Media;
use enzimos_platform::{Result, files, json};
use serde_json::json as value;
use std::{
    path::Path,
    time::{Duration, Instant},
};

const DIRECTORY: &str = "/run/enzimos-live/media-review";
const LIMIT: usize = 32768;

pub fn early() -> Result<()> {
    crate::setup::live()?;
    let media = Media::open()?;
    if let Some(binding) = media.readonly_binding()? {
        verify_readonly(&media, &binding)?;
    }
    Ok(())
}

pub(crate) fn verify(media: &Media) -> Result<u64> {
    match media.readonly_binding()? {
        Some(binding) => verify_readonly(media, &binding),
        None => media.verify_manifest(),
    }
}

fn verify_readonly(media: &Media, binding: &serde_json::Value) -> Result<u64> {
    let path = Path::new(DIRECTORY);
    let directory = files::ensure_directory(path, 0o700, 0)?;
    let lease = path.join("scan.lock");
    let started = Instant::now();
    let lock = loop {
        if let Some(lock) = files::Lock::try_acquire(&lease, 0)? {
            break lock;
        }
        if started.elapsed() >= Duration::from_secs(1800) {
            return media.verify_manifest();
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let receipt = Path::new("manifest.json");
    if let Some(file) = files::optional_relative(&directory, receipt)? {
        let record = json::decode(&files::read_file(&file, LIMIT, Some(0), true)?, LIMIT)?;
        if record["binding"] == *binding
            && let Some(bytes) = record["bytes"].as_u64()
            && bytes > 0
            && bytes <= 256 * 1024u64 * 1024 * 1024
            && media.readonly_binding()?.as_ref() == Some(binding)
        {
            lock.recheck()?;
            return Ok(bytes);
        }
    }
    let bytes = media.verify_manifest()?;
    if media.readonly_binding()?.as_ref() == Some(binding) {
        lock.recheck()?;
        let body = json::canonical(&value!({"binding": binding, "bytes": bytes}))?;
        files::atomic_relative(&directory, receipt, &body, 0o600, Some(0), true, LIMIT)?;
    }
    Ok(bytes)
}
