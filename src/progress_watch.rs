// SPDX-License-Identifier: MIT
//! Progress-based supervision for long offline commands.
//!
//! Slow installation media stretch app installation far beyond its usual
//! minute. A fixed short deadline would fail a healthy but slow command, so a
//! supervised command keeps running while its progress measure keeps changing
//! and is stopped only when it stops changing for the stall window, or when it
//! reaches the absolute cap.
use enzimos_platform::{Error, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Lifetime and inactivity bounds for one supervised command.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Absolute lifetime, enforced by the bounded process runner.
    pub cap: Duration,
    /// Longest period without any change in the progress measure.
    pub stall: Duration,
}

/// Decides when a command has stopped making progress. Time is passed in, so
/// the decision is tested with a fake clock.
#[derive(Debug)]
pub(crate) struct Progress {
    stall: Duration,
    last: Option<u64>,
    changed_at: Instant,
}

impl Progress {
    pub(crate) fn new(start: Instant, stall: Duration) -> Self {
        Self {
            stall,
            last: None,
            changed_at: start,
        }
    }
    /// Record one sample and report whether the stall window has passed.
    pub(crate) fn stalled(&mut self, now: Instant, sample: u64) -> bool {
        if self.last != Some(sample) {
            if self.last.is_some() {
                self.changed_at = self.changed_at.max(now);
            }
            self.last = Some(sample);
        }
        now.saturating_duration_since(self.changed_at) >= self.stall
    }
}

/// Paces "still installing" lines from the bytes a long command has written,
/// so a quiet transaction still shows that it is moving.
pub(crate) struct Heartbeat {
    started: Instant,
    base: u64,
    every: Duration,
    next: std::sync::Mutex<Instant>,
}

impl Heartbeat {
    pub(crate) fn new(started: Instant, base: u64, every: Duration) -> Self {
        Self {
            started,
            base,
            every,
            next: std::sync::Mutex::new(started + every),
        }
    }
    /// The line to print for a sample taken at `now`, at most once per interval.
    pub(crate) fn line(&self, now: Instant, used: u64) -> Option<String> {
        let mut next = self.next.lock().ok()?;
        if now < *next {
            return None;
        }
        *next = now + self.every;
        Some(format!(
            "    still installing: {} MB written after {} s",
            used.saturating_sub(self.base) / 1_000_000,
            now.saturating_duration_since(self.started).as_secs()
        ))
    }
}

/// Run `command` with `limits.cap` as its absolute deadline while sampling
/// `probe`. When the sampled value stops changing for `limits.stall`, the
/// command's own process group is stopped and a stall error is returned.
pub(crate) fn supervise<T>(
    limits: Limits,
    probe: &(dyn Fn() -> u64 + Sync),
    command: impl FnOnce(Duration) -> Result<T>,
) -> Result<T> {
    supervise_every(limits, Duration::from_secs(1), probe, command)
}

fn supervise_every<T>(
    limits: Limits,
    interval: Duration,
    probe: &(dyn Fn() -> u64 + Sync),
    command: impl FnOnce(Duration) -> Result<T>,
) -> Result<T> {
    if limits.stall.is_zero() || limits.stall >= limits.cap {
        return Err(Error("invalid command progress limits".into()));
    }
    let done = AtomicBool::new(false);
    let stopped = AtomicBool::new(false);
    let result = std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut progress = Progress::new(Instant::now(), limits.stall);
            while !done.load(Ordering::Acquire) {
                if progress.stalled(Instant::now(), probe()) {
                    stopped.store(true, Ordering::Release);
                    stop_children();
                    break;
                }
                std::thread::sleep(interval);
            }
        });
        let result = command(limits.cap);
        done.store(true, Ordering::Release);
        result
    });
    if stopped.load(Ordering::Acquire) {
        return Err(Error(format!(
            "command made no progress for {} minutes and was stopped; outcome requires inspection",
            limits.stall.as_secs().div_ceil(60)
        )));
    }
    result.map_err(|Error(message)| {
        if message.starts_with("command deadline exceeded") {
            Error(format!(
                "command was still running after {} minutes and was stopped; outcome requires inspection",
                limits.cap.as_secs() / 60
            ))
        } else {
            Error(message)
        }
    })
}

/// Total bytes in use on the filesystem holding `directory`.
#[allow(unsafe_code, reason = "Linux syscall ABI (fstatvfs).")]
pub(crate) fn filesystem_used(directory: std::os::fd::BorrowedFd<'_>) -> u64 {
    use std::os::fd::AsRawFd;
    // SAFETY: an all-zero statvfs is a valid value for fstatvfs to fill.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is borrowed for the call and `stat` is writable.
    let rc = unsafe { libc::fstatvfs(directory.as_raw_fd(), &mut stat) };
    if rc != 0 {
        return 0;
    }
    (stat.f_blocks.saturating_sub(stat.f_bfree)).saturating_mul(stat.f_frsize)
}

/// Bytes read and written so far by this process's direct children.
pub(crate) fn children_io() -> u64 {
    children()
        .into_iter()
        .filter_map(|pid| std::fs::read_to_string(format!("/proc/{pid}/io")).ok())
        .map(|text| {
            text.lines()
                .filter_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    matches!(key, "rchar" | "wchar")
                        .then(|| value.trim().parse::<u64>().ok())
                        .flatten()
                })
                .sum::<u64>()
        })
        .sum()
}

/// Direct children that lead their own session. The bounded runner starts
/// each command in a new session, so this names only supervised commands.
fn children() -> Vec<i32> {
    let me = std::process::id() as i32;
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&pid| {
            std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .ok()
                .and_then(|stat| {
                    // The command name may contain spaces; fields follow the last ')'.
                    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
                    let parent = fields.get(1)?.parse::<i32>().ok()?;
                    let session = fields.get(3)?.parse::<i32>().ok()?;
                    Some(parent == me && session == pid)
                })
                .unwrap_or(false)
        })
        .collect()
}

#[allow(unsafe_code, reason = "Linux syscall ABI (kill).")]
fn stop_children() {
    for pid in children() {
        // SAFETY: kill takes no pointers; the negative ID names the child's own process group.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use enzimos_platform::process;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicU64;

    #[test]
    fn heartbeat_reports_written_bytes_once_per_interval() {
        let start = Instant::now();
        let beat = Heartbeat::new(start, 1_000_000, Duration::from_secs(15));
        assert_eq!(beat.line(start + Duration::from_secs(5), 9_000_000), None);
        assert_eq!(
            beat.line(start + Duration::from_secs(15), 251_000_000)
                .as_deref(),
            Some("    still installing: 250 MB written after 15 s")
        );
        assert_eq!(beat.line(start + Duration::from_secs(20), 300_000_000), None);
        assert!(beat.line(start + Duration::from_secs(31), 300_000_000).is_some());
    }

    // Supervision stops any of this process's session-leading children, so
    // tests that start commands must not overlap.
    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn changing_samples_renew_the_stall_window() {
        let start = Instant::now();
        let mut progress = Progress::new(start, Duration::from_secs(60));
        assert!(!progress.stalled(start, 1));
        assert!(!progress.stalled(start + Duration::from_secs(59), 1));
        assert!(!progress.stalled(start + Duration::from_secs(90), 2));
        assert!(!progress.stalled(start + Duration::from_secs(149), 2));
        assert!(progress.stalled(start + Duration::from_secs(150), 2));
    }

    #[test]
    fn a_long_but_progressing_command_outlives_the_stall_window() {
        let _serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A slow medium: the command writes a little every 100 ms for 2.5 s,
        // far longer than the 1 s stall window.
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("slow");
        let probe = || std::fs::metadata(&file).map_or(0, |m| m.len());
        let script = format!(
            "for i in $(seq 1 25); do printf x >> '{}'; sleep 0.1; done",
            file.display()
        );
        let started = Instant::now();
        let output = supervise_every(
            Limits {
                cap: Duration::from_secs(30),
                stall: Duration::from_secs(1),
            },
            Duration::from_millis(50),
            &probe,
            |cap| process::run("/usr/bin/sh", &["-c", &script], &[], cap, 4096),
        )
        .unwrap();
        assert!(output.status.success());
        assert!(started.elapsed() >= Duration::from_millis(2400));
        assert_eq!(std::fs::metadata(&file).unwrap().len(), 25);
    }

    #[test]
    fn a_command_without_progress_is_stopped() {
        let _serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counter = AtomicU64::new(7);
        let probe = || counter.load(Ordering::Relaxed);
        let started = Instant::now();
        let error = supervise_every(
            Limits {
                cap: Duration::from_secs(60),
                stall: Duration::from_secs(1),
            },
            Duration::from_millis(50),
            &probe,
            |cap| process::run("/usr/bin/sleep", &["30"], &[], cap, 4096),
        )
        .err()
        .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        assert!(error.0.contains("made no progress"), "{}", error.0);
    }

    #[test]
    fn the_absolute_cap_still_applies_with_a_clear_message() {
        let _serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let counter = AtomicU64::new(0);
        let probe = || counter.fetch_add(1, Ordering::Relaxed);
        let error = supervise_every(
            Limits {
                cap: Duration::from_secs(2),
                stall: Duration::from_secs(1),
            },
            Duration::from_millis(50),
            &probe,
            |cap| process::run("/usr/bin/sleep", &["30"], &[], cap, 4096),
        )
        .err()
        .unwrap();
        assert!(error.0.contains("still running after"), "{}", error.0);
    }

    #[test]
    fn stall_window_must_be_shorter_than_the_cap() {
        let probe = || 0;
        let refused = supervise(
            Limits {
                cap: Duration::from_secs(5),
                stall: Duration::from_secs(5),
            },
            &probe,
            |_| Ok(()),
        );
        assert!(refused.is_err());
    }
}
