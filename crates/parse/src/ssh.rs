//! What an SSH client sends before encryption (spec 11 §5): its identification string and its
//! `SSH_MSG_KEXINIT`, and the HASSH fingerprint (Salesforce's published method, BSD-3-Clause).

use md5::{Digest as _, Md5};
use serde::Serialize;

use crate::cursor::Cursor;
use crate::{Error, hex, text};

/// The most bytes looked through for the identification line.
const MAX_PREAMBLE: usize = 8 << 10;
/// The longest identification line accepted (RFC 4253 allows 255 bytes; clients send more).
const MAX_IDENTIFICATION: usize = 1024;
/// The largest packet read.
const MAX_PACKET: usize = 256 << 10;
const KEXINIT: u8 = 20;

/// The client's algorithm lists from its `SSH_MSG_KEXINIT`, each as sent (comma-separated).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Kexinit {
    /// Key exchange methods.
    pub kex: String,
    /// Host key algorithms.
    pub host_key: String,
    /// Ciphers, client to server.
    pub encryption: String,
    /// Ciphers, server to client.
    pub encryption_server: String,
    /// MACs, client to server.
    pub mac: String,
    /// MACs, server to client.
    pub mac_server: String,
    /// Compression, client to server.
    pub compression: String,
    /// Compression, server to client.
    pub compression_server: String,
}

impl Kexinit {
    /// HASSH's input: the client-to-server key exchange, cipher, MAC, and compression lists,
    /// joined by semicolons.
    pub fn hassh_algorithms(&self) -> String {
        format!(
            "{};{};{};{}",
            self.kex, self.encryption, self.mac, self.compression
        )
    }

    /// The HASSH: the MD5 of [`Kexinit::hassh_algorithms`], in hex.
    pub fn hassh(&self) -> String {
        hex(&Md5::digest(self.hassh_algorithms().as_bytes()))
    }
}

/// What a client sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Client {
    /// The identification line without its line end (`SSH-2.0-OpenSSH_9.6 comment`).
    pub identification: String,
    /// The protocol version (`2.0`).
    pub protocol: String,
    /// The software version (`OpenSSH_9.6`).
    pub software: String,
    /// The comments after the software version.
    pub comments: Option<String>,
    /// The key exchange offer, if it followed.
    pub kexinit: Option<Kexinit>,
}

/// Parses the identification line and, if it follows, the `SSH_MSG_KEXINIT`.
pub fn parse(bytes: &[u8]) -> Result<Client, Error> {
    let preamble = bytes.get(..bytes.len().min(MAX_PREAMBLE)).unwrap_or(bytes);
    // Lines before the identification are allowed (RFC 4253 §4.2); find the one starting `SSH-`.
    let mut offset = 0usize;
    let (line, after) = loop {
        let rest = preamble.get(offset..).ok_or(Error::Truncated)?;
        let end = rest.iter().position(|&c| c == b'\n');
        let line = rest.get(..end.unwrap_or(rest.len())).unwrap_or_default();
        if line.starts_with(b"SSH-") {
            let after = end.and_then(|e| offset.checked_add(e)?.checked_add(1));
            break (line, after);
        }
        let Some(end) = end else {
            return Err(Error::Malformed("no identification line"));
        };
        offset = offset
            .checked_add(end)
            .and_then(|o| o.checked_add(1))
            .ok_or(Error::Truncated)?;
    };
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() > MAX_IDENTIFICATION {
        return Err(Error::TooLarge("identification"));
    }
    let after_prefix = line.get(4..).unwrap_or_default();
    let dash = after_prefix
        .iter()
        .position(|&c| c == b'-')
        .ok_or(Error::Malformed("identification"))?;
    let (protocol, rest) = after_prefix.split_at(dash);
    let rest = rest.get(1..).unwrap_or_default();
    let (software, comments) = match rest.iter().position(|&c| c == b' ') {
        Some(space) => {
            let (software, comments) = rest.split_at(space);
            (software, Some(text(comments.get(1..).unwrap_or_default())))
        }
        None => (rest, None),
    };
    let kexinit = after
        .and_then(|a| bytes.get(a..))
        .and_then(|packet| kexinit(packet).ok());
    Ok(Client {
        identification: text(line),
        protocol: text(protocol),
        software: text(software),
        comments,
        kexinit,
    })
}

/// The binary packet after the identification: `uint32 length, byte padding, payload, padding`.
fn kexinit(bytes: &[u8]) -> Result<Kexinit, Error> {
    let mut c = Cursor::new(bytes);
    let length =
        usize::try_from(c.u32().ok_or(Error::Truncated)?).map_err(|_| Error::TooLarge("packet"))?;
    if length > MAX_PACKET {
        return Err(Error::TooLarge("packet"));
    }
    let padding = usize::from(c.u8().ok_or(Error::Truncated)?);
    let payload_length = length
        .checked_sub(padding)
        .and_then(|n| n.checked_sub(1))
        .ok_or(Error::Malformed("padding"))?;
    let mut p = Cursor::new(c.take(payload_length).ok_or(Error::Truncated)?);
    if p.u8() != Some(KEXINIT) {
        return Err(Error::Malformed("not KEXINIT"));
    }
    p.take(16).ok_or(Error::Truncated)?;
    let mut list = || p.vec32().map(text).ok_or(Error::Truncated);
    Ok(Kexinit {
        kex: list()?,
        host_key: list()?,
        encryption: list()?,
        encryption_server: list()?,
        mac: list()?,
        mac_server: list()?,
        compression: list()?,
        compression_server: list()?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;

    /// Cyberduck 6.7.1's lists from HASSH's README.
    pub(crate) const CYBERDUCK: [&str; 4] = [
        "curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256,ecdh-sha2-nistp521,\
         ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha1,\
         diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,diffie-hellman-group14-sha256,\
         diffie-hellman-group15-sha512,diffie-hellman-group16-sha512,diffie-hellman-group17-sha512,\
         diffie-hellman-group18-sha512,diffie-hellman-group14-sha256@ssh.com,\
         diffie-hellman-group15-sha256,diffie-hellman-group15-sha256@ssh.com,\
         diffie-hellman-group15-sha384@ssh.com,diffie-hellman-group16-sha256,\
         diffie-hellman-group16-sha384@ssh.com,diffie-hellman-group16-sha512@ssh.com,\
         diffie-hellman-group18-sha512@ssh.com",
        "aes128-cbc,aes128-ctr,aes192-cbc,aes192-ctr,aes256-cbc,aes256-ctr,blowfish-cbc,\
         blowfish-ctr,cast128-cbc,cast128-ctr,idea-cbc,idea-ctr,serpent128-cbc,serpent128-ctr,\
         serpent192-cbc,serpent192-ctr,serpent256-cbc,serpent256-ctr,3des-cbc,3des-ctr,\
         twofish128-cbc,twofish128-ctr,twofish192-cbc,twofish192-ctr,twofish256-cbc,\
         twofish256-ctr,twofish-cbc,arcfour,arcfour128,arcfour256",
        "hmac-sha1,hmac-sha1-96,hmac-md5,hmac-md5-96,hmac-sha2-256,hmac-sha2-512",
        "zlib@openssh.com,zlib,none",
    ];

    /// An identification line and a KEXINIT packet offering `lists` (kex, cipher, MAC,
    /// compression).
    pub(crate) fn client(identification: &str, lists: [&str; 4]) -> Vec<u8> {
        let [kex, cipher, mac, compression] = lists;
        let mut payload = vec![KEXINIT];
        payload.extend_from_slice(&[0x55; 16]);
        for list in [
            kex,
            "ssh-ed25519",
            cipher,
            cipher,
            mac,
            mac,
            compression,
            compression,
            "",
            "",
        ] {
            payload.extend_from_slice(&u32::try_from(list.len()).unwrap().to_be_bytes());
            payload.extend_from_slice(list.as_bytes());
        }
        payload.extend_from_slice(&[0, 0, 0, 0, 0]);
        let padding = 8 - (payload.len() + 5) % 8 + 4;
        let mut bytes = format!("{identification}\r\n").into_bytes();
        let length = u32::try_from(payload.len() + padding + 1).unwrap();
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.push(u8::try_from(padding).unwrap());
        bytes.extend(payload);
        bytes.extend(std::iter::repeat_n(0, padding));
        bytes
    }

    #[test]
    fn hassh_published_example() {
        let bytes = client(
            "SSH-2.0-Cyberduck/6.7.1.28683 (Mac OS X/10.13.6) (x86_64)",
            CYBERDUCK,
        );
        let c = parse(&bytes).unwrap();
        assert_eq!(c.protocol, "2.0");
        assert_eq!(c.software, "Cyberduck/6.7.1.28683");
        assert_eq!(c.comments.as_deref(), Some("(Mac OS X/10.13.6) (x86_64)"));
        let k = c.kexinit.unwrap();
        assert_eq!(k.host_key, "ssh-ed25519");
        assert_eq!(k.hassh(), "8a8ae540028bf433cd68356c1b9e8d5b");
    }

    #[test]
    fn identification_alone_and_after_other_lines() {
        let c = parse(b"SSH-2.0-libssh_0.9.6\r\n").unwrap();
        assert_eq!(c.software, "libssh_0.9.6");
        assert_eq!(c.kexinit, None);
        let c = parse(b"hello\r\nSSH-1.99-OpenSSH_3.9p1").unwrap();
        assert_eq!(
            (c.protocol.as_str(), c.software.as_str()),
            ("1.99", "OpenSSH_3.9p1")
        );
        assert!(parse(b"GET / HTTP/1.1\r\n").is_err());
        assert!(parse(b"").is_err());
    }

    #[test]
    fn a_bad_packet_keeps_the_identification() {
        let mut bytes = b"SSH-2.0-Go\r\n".to_vec();
        bytes.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 4, 20]);
        let c = parse(&bytes).unwrap();
        assert_eq!(c.software, "Go");
        assert_eq!(c.kexinit, None);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(bytes: Vec<u8>) {
            let _ = parse(&bytes);
            let mut with_prefix = b"SSH-2.0-x\r\n".to_vec();
            with_prefix.extend(bytes);
            let _ = parse(&with_prefix);
        }
    }
}
