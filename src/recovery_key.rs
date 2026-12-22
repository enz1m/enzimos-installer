//! The recovery key every encrypted disk gets beside its passphrase.
use enzimos_platform::Result;
use std::{fs::File, io::Read as _};
use zeroize::Zeroizing;

const GROUPS: usize = 6;
const LETTERS: usize = 4;
const LENGTH: usize = GROUPS * (LETTERS + 1) - 1;
/// Capital letters and digits that are hard to confuse on paper.
const ALPHABET: &[u8; 27] = b"ABCDEFGHJKMNPQRSTUWXYZ34679";

/// The LUKS2 token that marks slot 1 as the recovery key. systemd reads only its type, so it
/// keeps offering the recovery key; `enzimos-key` tells our own prompts how the key is written.
pub const TOKEN: &[u8] = br#"{"type":"systemd-recovery","keyslots":["1"],"enzimos-key":"6x4"}"#;

pub fn generate() -> Result<Zeroizing<String>> {
    // Bytes past the last whole multiple of the alphabet would favour its first letters.
    const FAIR: usize = 256 - 256 % ALPHABET.len();
    let mut source = File::open("/dev/urandom")?;
    let mut key = Zeroizing::new(String::with_capacity(LENGTH));
    let mut byte = Zeroizing::new([0u8; 1]);
    while key.len() < LENGTH {
        if key.len() % (LETTERS + 1) == LETTERS {
            key.push('-');
        }
        source.read_exact(&mut *byte)?;
        let value = usize::from(byte[0]);
        if value < FAIR {
            key.push(char::from(ALPHABET[value % ALPHABET.len()]));
        }
    }
    Ok(key)
}

/// Whether `key` is written exactly as shown to the person: capitals with dashes.
pub fn valid(key: &str) -> bool {
    key.len() == LENGTH
        && key.bytes().enumerate().all(|(index, byte)| {
            if index % (LETTERS + 1) == LETTERS {
                byte == b'-'
            } else {
                ALPHABET.contains(&byte)
            }
        })
}
