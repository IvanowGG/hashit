//! Hash algorithms behind one streaming interface.

use clap::ValueEnum;
use serde::Serialize;
use sha2::Digest;
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Blake3,
}

impl Algorithm {
    pub const ALL: [Algorithm; 5] = [
        Algorithm::Md5,
        Algorithm::Sha1,
        Algorithm::Sha256,
        Algorithm::Sha512,
        Algorithm::Blake3,
    ];

    /// Length of the hex digest.
    pub fn hex_len(self) -> usize {
        match self {
            Algorithm::Md5 => 32,
            Algorithm::Sha1 => 40,
            Algorithm::Sha256 | Algorithm::Blake3 => 64,
            Algorithm::Sha512 => 128,
        }
    }

    /// Name used in BSD-style tags (`SHA256 (file) = ...`).
    pub fn tag(self) -> &'static str {
        match self {
            Algorithm::Md5 => "MD5",
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
            Algorithm::Blake3 => "BLAKE3",
        }
    }

    /// Conventional checksum file name (`SHA256SUMS`, `B3SUMS`, ...).
    pub fn sums_file(self) -> &'static str {
        match self {
            Algorithm::Md5 => "MD5SUMS",
            Algorithm::Sha1 => "SHA1SUMS",
            Algorithm::Sha256 => "SHA256SUMS",
            Algorithm::Sha512 => "SHA512SUMS",
            Algorithm::Blake3 => "B3SUMS",
        }
    }

    /// Guesses the algorithm from a checksum file name such as `SHA512SUMS` or `x.md5`.
    pub fn from_file_name(name: &str) -> Option<Algorithm> {
        let n = name.to_ascii_lowercase();
        let checks: [(&[&str], Algorithm); 5] = [
            (&["sha512", ".sha512"], Algorithm::Sha512),
            (&["sha256", ".sha256"], Algorithm::Sha256),
            (&["sha1", ".sha1"], Algorithm::Sha1),
            (&["md5"], Algorithm::Md5),
            (&["b3sums", ".b3", "blake3"], Algorithm::Blake3),
        ];
        checks
            .iter()
            .find(|(keys, _)| keys.iter().any(|k| n.contains(k)))
            .map(|(_, a)| *a)
    }

    pub fn hasher(self) -> Hasher {
        match self {
            Algorithm::Md5 => Hasher::Md5(md5::Md5::new()),
            Algorithm::Sha1 => Hasher::Sha1(sha1::Sha1::new()),
            Algorithm::Sha256 => Hasher::Sha256(sha2::Sha256::new()),
            Algorithm::Sha512 => Hasher::Sha512(sha2::Sha512::new()),
            Algorithm::Blake3 => Hasher::Blake3(Box::new(blake3::Hasher::new())),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.tag().to_ascii_lowercase())
    }
}

impl FromStr for Algorithm {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().replace('-', "").as_str() {
            "md5" => Ok(Algorithm::Md5),
            "sha1" => Ok(Algorithm::Sha1),
            "sha256" => Ok(Algorithm::Sha256),
            "sha512" => Ok(Algorithm::Sha512),
            "blake3" | "b3" => Ok(Algorithm::Blake3),
            other => Err(format!("unknown algorithm '{other}'")),
        }
    }
}

/// A running hash computation.
pub enum Hasher {
    Md5(md5::Md5),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
    Blake3(Box<blake3::Hasher>),
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

impl Hasher {
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Md5(h) => h.update(data),
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha512(h) => h.update(data),
            Hasher::Blake3(h) => {
                h.update(data);
            }
        }
    }

    pub fn finish_hex(self) -> String {
        match self {
            Hasher::Md5(h) => hex(&h.finalize()),
            Hasher::Sha1(h) => hex(&h.finalize()),
            Hasher::Sha256(h) => hex(&h.finalize()),
            Hasher::Sha512(h) => hex(&h.finalize()),
            Hasher::Blake3(h) => h.finalize().to_hex().to_string(),
        }
    }
}

/// Hashes a byte slice in one go.
pub fn hash_bytes(algo: Algorithm, data: &[u8]) -> String {
    let mut h = algo.hasher();
    h.update(data);
    h.finish_hex()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors_for_abc() {
        let expect = [
            (Algorithm::Md5, "900150983cd24fb0d6963f7d28e17f72"),
            (Algorithm::Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                Algorithm::Sha256,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                Algorithm::Sha512,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
            (
                Algorithm::Blake3,
                "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
            ),
        ];
        for (algo, hex) in expect {
            let got = hash_bytes(algo, b"abc");
            assert_eq!(got, hex, "{algo}");
            assert_eq!(got.len(), algo.hex_len());
        }
    }

    #[test]
    fn streaming_equals_one_shot() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 253) as u8).collect();
        for algo in Algorithm::ALL {
            let mut h = algo.hasher();
            for chunk in data.chunks(777) {
                h.update(chunk);
            }
            assert_eq!(h.finish_hex(), hash_bytes(algo, &data));
        }
    }

    #[test]
    fn names() {
        assert_eq!("SHA-256".parse::<Algorithm>().unwrap(), Algorithm::Sha256);
        assert_eq!("b3".parse::<Algorithm>().unwrap(), Algorithm::Blake3);
        assert!("crc32".parse::<Algorithm>().is_err());
        assert_eq!(
            Algorithm::from_file_name("SHA512SUMS"),
            Some(Algorithm::Sha512)
        );
        assert_eq!(
            Algorithm::from_file_name("release.md5"),
            Some(Algorithm::Md5)
        );
        assert_eq!(Algorithm::from_file_name("B3SUMS"), Some(Algorithm::Blake3));
        assert_eq!(Algorithm::from_file_name("checksums.txt"), None);
    }
}
