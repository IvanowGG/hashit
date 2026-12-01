//! Reading and writing checksum files (GNU coreutils and BSD tag formats).

use crate::algo::Algorithm;
use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
pub enum ParseError {
    #[error("line {line}: not a checksum line: {text}")]
    Malformed { line: usize, text: String },
    #[error("line {line}: cannot tell the algorithm of a {len}-character hash (use --algo)")]
    UnknownLength { line: usize, len: usize },
}

/// One expected checksum.
#[derive(Debug, Clone, PartialEq)]
pub struct Expected {
    pub algo: Algorithm,
    pub hash: String,
    pub path: String,
    pub line: usize,
}

/// `<hash>  <path>`; paths with backslashes or newlines are escaped like GNU coreutils
/// (a leading `\` marks an escaped line).
pub fn gnu_line(hash: &str, path: &str) -> String {
    if path.contains(['\\', '\n', '\r']) {
        let escaped = path
            .replace('\\', "\\\\")
            .replace('\n', "\\n")
            .replace('\r', "\\r");
        format!("\\{hash}  {escaped}")
    } else {
        format!("{hash}  {path}")
    }
}

/// `SHA256 (<path>) = <hash>`
pub fn bsd_line(algo: Algorithm, hash: &str, path: &str) -> String {
    format!("{} ({path}) = {hash}", algo.tag())
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn algo_for_len(len: usize, hint: Option<Algorithm>, line: usize) -> Result<Algorithm, ParseError> {
    if let Some(a) = hint.filter(|a| a.hex_len() == len) {
        return Ok(a);
    }
    match len {
        32 => Ok(Algorithm::Md5),
        40 => Ok(Algorithm::Sha1),
        64 => Ok(Algorithm::Sha256),
        128 => Ok(Algorithm::Sha512),
        _ => Err(ParseError::UnknownLength { line, len }),
    }
}

/// Parses a checksum file. `hint` decides between algorithms with the same hash length
/// (SHA-256 vs BLAKE3). Blank lines and `#` comments are skipped.
pub fn parse(text: &str, hint: Option<Algorithm>) -> Result<Vec<Expected>, ParseError> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let l = raw.trim_end_matches('\r');
        if l.trim().is_empty() || l.starts_with('#') {
            continue;
        }
        // BSD tag: ALGO (path) = hash
        if let Some((left, hash)) = l.rsplit_once(") = ")
            && let Some((tag, path)) = left.split_once(" (")
            && let Ok(algo) = tag.parse::<Algorithm>()
            && is_hex(hash.trim())
        {
            out.push(Expected {
                algo,
                hash: hash.trim().to_lowercase(),
                path: path.to_string(),
                line,
            });
            continue;
        }
        // GNU: [\]hash␠␠path or hash␠*path (binary mode)
        let (escaped, body) = match l.strip_prefix('\\') {
            Some(rest) => (true, rest),
            None => (false, l),
        };
        let Some((hash, rest)) = body.split_once(' ') else {
            return Err(ParseError::Malformed {
                line,
                text: l.to_string(),
            });
        };
        let path = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('*'));
        let (Some(path), true) = (path, is_hex(hash)) else {
            return Err(ParseError::Malformed {
                line,
                text: l.to_string(),
            });
        };
        if path.is_empty() {
            return Err(ParseError::Malformed {
                line,
                text: l.to_string(),
            });
        }
        let algo = algo_for_len(hash.len(), hint, line)?;
        out.push(Expected {
            algo,
            hash: hash.to_lowercase(),
            path: if escaped {
                unescape(path)
            } else {
                path.to_string()
            },
            line,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn writes_lines() {
        assert_eq!(gnu_line("ab", "dir/file.txt"), "ab  dir/file.txt");
        assert_eq!(gnu_line("ab", "a\\b\nc"), "\\ab  a\\\\b\\nc");
        assert_eq!(bsd_line(Algorithm::Sha256, "ab", "f"), "SHA256 (f) = ab");
    }

    #[test]
    fn parses_gnu_bsd_and_binary_marker() {
        let text = format!(
            "# comment\n{ABC256}  a.txt\n{ABC256} *b.bin\nMD5 (c d.txt) = 900150983CD24FB0D6963F7D28E17F72\n\n"
        );
        let e = parse(&text, None).unwrap();
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].path, "a.txt");
        assert_eq!(e[0].algo, Algorithm::Sha256);
        assert_eq!(e[1].path, "b.bin");
        assert_eq!(e[2].algo, Algorithm::Md5);
        assert_eq!(e[2].path, "c d.txt");
        assert_eq!(e[2].hash, "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(e[2].line, 4);
    }

    #[test]
    fn hint_selects_blake3_and_escapes_round_trip() {
        let line = gnu_line(ABC256, "we\\ird\nname");
        let e = parse(&line, Some(Algorithm::Blake3)).unwrap();
        assert_eq!(e[0].algo, Algorithm::Blake3);
        assert_eq!(e[0].path, "we\\ird\nname");
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(
            parse("hello world", None),
            Err(ParseError::Malformed { line: 1, .. })
        ));
        assert_eq!(
            parse("abcd  file", None),
            Err(ParseError::UnknownLength { line: 1, len: 4 })
        );
        assert!(parse(&format!("{ABC256}  "), None).is_err());
    }
}
