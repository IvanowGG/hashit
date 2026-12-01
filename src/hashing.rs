//! Collecting inputs and hashing them in parallel with progress reporting.

use crate::algo::{Algorithm, Hasher};
use anyhow::{Context, Result, bail};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use rayon::prelude::*;
use serde::Serialize;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const BUF: usize = 256 * 1024;

/// A file to hash; `display` is the path as it will be printed and written to checksum files.
#[derive(Debug, Clone, PartialEq)]
pub struct Input {
    pub path: PathBuf,
    pub display: String,
    pub size: u64,
}

/// Path with forward slashes, so checksum files work on every OS.
pub fn portable(p: &Path) -> String {
    let s = p.to_string_lossy();
    let s = s.strip_prefix("./").unwrap_or(&s);
    if cfg!(windows) {
        s.replace('\\', "/").trim_start_matches("./").to_string()
    } else {
        s.to_string()
    }
}

/// Expands arguments: files as given, directories recursively (sorted, hidden files only with `hidden`).
pub fn collect(args: &[PathBuf], hidden: bool) -> Result<Vec<Input>> {
    let mut inputs = Vec::new();
    for arg in args {
        let meta = std::fs::metadata(arg)
            .with_context(|| format!("{}: no such file or directory", arg.display()))?;
        if meta.is_file() {
            inputs.push(Input {
                path: arg.clone(),
                display: portable(arg),
                size: meta.len(),
            });
        } else if meta.is_dir() {
            let walker = WalkDir::new(arg)
                .sort_by_file_name()
                .into_iter()
                .filter_entry(|e| {
                    hidden || e.depth() == 0 || !e.file_name().to_string_lossy().starts_with('.')
                });
            for entry in walker {
                let entry = entry?;
                if entry.file_type().is_file() {
                    inputs.push(Input {
                        display: portable(entry.path()),
                        size: entry.metadata().map(|m| m.len()).unwrap_or(0),
                        path: entry.into_path(),
                    });
                }
            }
        } else {
            bail!("{}: not a regular file or directory", arg.display());
        }
    }
    Ok(inputs)
}

/// Streams a reader through several hashers at once.
pub fn hash_reader(
    mut reader: impl Read,
    algos: &[Algorithm],
    progress: &dyn Fn(u64),
) -> io::Result<Vec<String>> {
    let mut hashers: Vec<Hasher> = algos.iter().map(|a| a.hasher()).collect();
    let mut buf = vec![0u8; BUF];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        for h in &mut hashers {
            h.update(&buf[..n]);
        }
        progress(n as u64);
    }
    Ok(hashers.into_iter().map(Hasher::finish_hex).collect())
}

/// Result for one input.
#[derive(Debug, Clone, Serialize)]
pub struct Digest {
    pub path: String,
    pub size: u64,
    /// One hash per requested algorithm, in the same order.
    pub hashes: Vec<(Algorithm, String)>,
}

/// Creates the overall progress bar (hidden when stderr is not a terminal or `quiet`).
pub fn progress_bar(total: u64, files: usize, show: bool) -> ProgressBar {
    if !show {
        return ProgressBar::hidden();
    }
    let pb = ProgressBar::with_draw_target(Some(total), ProgressDrawTarget::stderr());
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.cyan} [{bar:32.cyan/blue}] {bytes}/{total_bytes} {bytes_per_sec} · {msg} · ETA {eta}",
        )
        .expect("valid template")
        .progress_chars("━╸─"),
    );
    pb.set_message(format!("{files} files"));
    pb
}

/// Hashes all inputs in parallel; results keep the input order. Unreadable files are
/// returned as errors next to their path.
pub fn hash_all(
    inputs: &[Input],
    algos: &[Algorithm],
    pb: &ProgressBar,
) -> Vec<Result<Digest, (String, String)>> {
    inputs
        .par_iter()
        .map(|input| {
            let file =
                File::open(&input.path).map_err(|e| (input.display.clone(), e.to_string()))?;
            let hashes = hash_reader(file, algos, &|n| pb.inc(n))
                .map_err(|e| (input.display.clone(), e.to_string()))?;
            Ok(Digest {
                path: input.display.clone(),
                size: input.size,
                hashes: algos.iter().copied().zip(hashes).collect(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn collects_files_and_directories_in_order() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("sub/.git")).unwrap();
        fs::write(dir.path().join("b.txt"), "b").unwrap();
        fs::write(dir.path().join("a.txt"), "a").unwrap();
        fs::write(dir.path().join("sub/c.txt"), "c").unwrap();
        fs::write(dir.path().join("sub/.git/x"), "x").unwrap();
        let inputs = collect(&[dir.path().to_path_buf()], false).unwrap();
        let names: Vec<String> = inputs
            .iter()
            .map(|i| {
                i.path
                    .strip_prefix(dir.path())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(names, ["a.txt", "b.txt", "sub/c.txt"]);
        assert_eq!(collect(&[dir.path().to_path_buf()], true).unwrap().len(), 4);
        assert!(collect(&[dir.path().join("missing")], false).is_err());
    }

    #[test]
    fn hashes_several_algorithms_in_one_pass() {
        let mut seen = 0u64;
        let cell = std::cell::Cell::new(0u64);
        let hashes = hash_reader(&b"abc"[..], &[Algorithm::Md5, Algorithm::Sha256], &|n| {
            cell.set(cell.get() + n)
        })
        .unwrap();
        seen += cell.get();
        assert_eq!(seen, 3);
        assert_eq!(hashes[0], "900150983cd24fb0d6963f7d28e17f72");
        assert!(hashes[1].starts_with("ba7816bf"));
    }

    #[test]
    fn parallel_results_keep_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut inputs = Vec::new();
        for i in 0..20 {
            let p = dir.path().join(format!("f{i:02}"));
            fs::write(&p, vec![i as u8; 1000 * i]).unwrap();
            inputs.push(Input {
                display: format!("f{i:02}"),
                size: 1000 * i as u64,
                path: p,
            });
        }
        inputs.push(Input {
            display: "gone".into(),
            size: 0,
            path: dir.path().join("gone"),
        });
        let results = hash_all(&inputs, &[Algorithm::Blake3], &ProgressBar::hidden());
        for (i, r) in results.iter().take(20).enumerate() {
            assert_eq!(r.as_ref().unwrap().path, format!("f{i:02}"));
        }
        assert!(results[20].is_err());
    }

    #[test]
    fn portable_paths() {
        assert_eq!(portable(Path::new("./a/b.txt")), "a/b.txt");
    }
}
