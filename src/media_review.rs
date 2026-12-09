// SPDX-License-Identifier: MIT
//! Share the manifest pass within one live boot for block-level read-only media.
use crate::media_source::{Media, Progress};
use enzimos_platform::{Result, files, json};
use serde_json::json as value;
use std::{
    path::Path,
    time::{Duration, Instant},
};

const DIRECTORY: &str = "/run/enzimos-live/media-review";
const LIMIT: usize = 32768;
const PROGRESS: &str = "progress";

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
    let mut relayed = String::new();
    let lock = loop {
        if let Some(lock) = files::Lock::try_acquire(&lease, 0)? {
            break lock;
        }
        if started.elapsed() >= Duration::from_secs(1800) {
            return media.verify_manifest();
        }
        // The check started at boot holds the lease; repeat its count for the caller.
        if let Some(line) = relay(&directory)?
            && line != relayed
        {
            eprintln!("{line}");
            relayed = line;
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
    let bytes = media.verify_manifest_reporting(&mut |progress| {
        // Progress is advisory: a failed write must not stop the check.
        let _ = files::atomic_relative(
            &directory,
            Path::new(PROGRESS),
            format!(
                "{} {} {} {}",
                progress.files, progress.count, progress.bytes, progress.total
            )
            .as_bytes(),
            0o600,
            Some(0),
            true,
            96,
        );
    })?;
    if media.readonly_binding()?.as_ref() == Some(binding) {
        lock.recheck()?;
        let body = json::canonical(&value!({"binding": binding, "bytes": bytes}))?;
        files::atomic_relative(&directory, receipt, &body, 0o600, Some(0), true, LIMIT)?;
    }
    Ok(bytes)
}

/// The early check's latest count as the line it printed, if it has one.
fn relay(directory: &std::fs::File) -> Result<Option<String>> {
    let Some(file) = files::optional_relative(directory, Path::new(PROGRESS))? else {
        return Ok(None);
    };
    let bytes = files::read_file(&file, 96, Some(0), true)?;
    Ok(progress_line(&String::from_utf8_lossy(&bytes)))
}

fn progress_line(record: &str) -> Option<String> {
    let mut fields = record.split_whitespace().map(|n| n.parse::<u64>().ok());
    let mut next = || fields.next().flatten();
    let (files, count, bytes, total) = (next()?, next()?, next()?, next()?);
    (files <= count && bytes <= total).then(|| {
        let progress = Progress {
            files: usize::try_from(files).ok()?,
            count: usize::try_from(count).ok()?,
            bytes,
            total,
        };
        Some(format!("    {}", progress.line()))
    })?
}

#[cfg(test)]
mod tests {
    #[test]
    fn relayed_progress_matches_the_direct_check_line() {
        assert_eq!(
            super::progress_line("41000 53548 1200000000 2900000000\n").as_deref(),
            Some("    checked 41000/53548 files, 1200000000/2900000000 bytes on the medium")
        );
        assert_eq!(super::progress_line("9 3 1 2"), None);
        assert_eq!(super::progress_line("1 3 9 2"), None);
        assert_eq!(super::progress_line("41000 53548"), None);
        assert_eq!(super::progress_line("half"), None);
    }
}
