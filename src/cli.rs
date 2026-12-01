//! Command-line interface.

use crate::algo::{Algorithm, hash_bytes};
use crate::hashing;
use crate::sums::{self, Expected};
use anyhow::{Context, Result, bail};
use clap::{Parser, ValueEnum};
use colored::Colorize;
use rayon::prelude::*;
use serde::Serialize;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

const EXAMPLES: &str = "\
Examples:
  hashit file.iso                           SHA-256, sha256sum-compatible output
  hashit -a blake3 -a md5 photos/           several algorithms (BSD tag lines), folders recursively
  hashit -o SHA256SUMS dist/*               write a checksum file
  hashit -c SHA256SUMS                      verify it (GNU or BSD format, algorithm auto-detected)
  hashit -c SHA256SUMS --ignore-missing     only check the files that are present
  hashit -c SHA256SUMS --status && deploy   exit code only
  hashit -a sha512 --json big.tar           JSON for scripts
  hashit -s \"hello\"                         hash a string
  cat file | hashit -                       hash stdin";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

/// Fast parallel checksums (MD5, SHA-1, SHA-256, SHA-512, BLAKE3): create and verify sha256sum-compatible files.
#[derive(Debug, Parser)]
#[command(name = "hashit", version, about, after_help = EXAMPLES)]
pub struct Cli {
    /// Files or directories to hash (- for stdin)
    #[arg(required_unless_present_any = ["check", "string"])]
    pub paths: Vec<PathBuf>,

    /// Algorithm(s): md5, sha1, sha256 (default), sha512, blake3; repeatable or comma separated
    #[arg(short, long = "algo", value_delimiter = ',')]
    pub algos: Vec<Algorithm>,

    /// Verify the checksums listed in FILE (repeatable)
    #[arg(short, long, value_name = "FILE", conflicts_with_all = ["paths", "string", "output", "tag"])]
    pub check: Vec<PathBuf>,

    /// Write the checksum lines to FILE
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// BSD-style lines: `SHA256 (file) = hash` (always used with several algorithms)
    #[arg(long)]
    pub tag: bool,

    /// Hash this text instead of files
    #[arg(short, long, value_name = "TEXT", conflicts_with = "paths")]
    pub string: Option<String>,

    /// JSON output
    #[arg(long)]
    pub json: bool,

    /// Print less: with --check only failures, with --output nothing
    #[arg(short, long)]
    pub quiet: bool,

    /// With --check: skip files that do not exist instead of reporting them
    #[arg(long)]
    pub ignore_missing: bool,

    /// With --check: print nothing, only set the exit code
    #[arg(long, conflicts_with = "json")]
    pub status: bool,

    /// Include hidden files when walking directories
    #[arg(short = 'H', long)]
    pub hidden: bool,

    /// Never show the progress bar
    #[arg(long)]
    pub no_progress: bool,

    /// Worker threads (default: all cores)
    #[arg(short = 'j', long, value_name = "N")]
    pub threads: Option<usize>,

    /// When to use colors
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,
}

fn setup_colors(choice: ColorChoice) {
    let enabled = match choice {
        ColorChoice::Always => true,
        ColorChoice::Never => false,
        ColorChoice::Auto => io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
    };
    colored::control::set_override(enabled);
}

fn dedup(algos: &[Algorithm]) -> Vec<Algorithm> {
    let mut out = Vec::new();
    for a in algos {
        if !out.contains(a) {
            out.push(*a);
        }
    }
    out
}

/// Runs the CLI and returns the exit code.
pub fn run(cli: Cli) -> Result<i32> {
    setup_colors(cli.color);
    if let Some(n) = cli.threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n.max(1))
            .build_global()
            .context("cannot configure threads")?;
    }
    let explicit = !cli.algos.is_empty();
    let algos = if explicit {
        dedup(&cli.algos)
    } else {
        vec![Algorithm::Sha256]
    };
    if cli.check.is_empty() && (cli.status || cli.ignore_missing) {
        bail!("--status and --ignore-missing only apply to --check");
    }
    if !cli.check.is_empty() {
        // An explicit --algo decides between same-length hashes (SHA-256 vs BLAKE3);
        // otherwise the checksum file name is used (B3SUMS, SHA512SUMS, *.md5 ...).
        return check(&cli, explicit.then(|| algos[0]));
    }
    let show_progress = !cli.no_progress && !cli.quiet && io::stderr().is_terminal();
    let bsd = cli.tag || algos.len() > 1;

    let mut lines: Vec<String> = Vec::new();
    let mut records: Vec<hashing::Digest> = Vec::new();
    let mut failures = 0;

    if let Some(text) = &cli.string {
        let hashes = algos
            .iter()
            .map(|a| (*a, hash_bytes(*a, text.as_bytes())))
            .collect();
        records.push(hashing::Digest {
            path: "-".into(),
            size: text.len() as u64,
            hashes,
        });
    } else {
        let (stdin_args, file_args): (Vec<PathBuf>, Vec<PathBuf>) = cli
            .paths
            .iter()
            .cloned()
            .partition(|p| p.as_os_str() == "-");
        if !stdin_args.is_empty() {
            let hashes = hashing::hash_reader(io::stdin().lock(), &algos, &|_| {})?;
            records.push(hashing::Digest {
                path: "-".into(),
                size: 0,
                hashes: algos.iter().copied().zip(hashes).collect(),
            });
        }
        let mut inputs = hashing::collect(&file_args, cli.hidden)?;
        if let Some(out) = &cli.output {
            // Never hash the checksum file we are about to (re)write.
            let target = std::path::absolute(out).unwrap_or_else(|_| out.clone());
            inputs.retain(|i| {
                std::path::absolute(&i.path).unwrap_or_else(|_| i.path.clone()) != target
            });
        }
        let total: u64 = inputs.iter().map(|i| i.size).sum();
        let pb = hashing::progress_bar(total, inputs.len(), show_progress);
        let started = Instant::now();
        for result in hashing::hash_all(&inputs, &algos, &pb) {
            match result {
                Ok(d) => records.push(d),
                Err((path, err)) => {
                    failures += 1;
                    pb.suspend(|| eprintln!("{} {path}: {err}", "error:".red().bold()));
                }
            }
        }
        pb.finish_and_clear();
        if show_progress {
            let secs = started.elapsed().as_secs_f64().max(0.001);
            eprintln!(
                "{}",
                format!(
                    "{} files · {} in {:.2}s · {}/s",
                    inputs.len(),
                    indicatif::HumanBytes(total),
                    secs,
                    indicatif::HumanBytes((total as f64 / secs) as u64)
                )
                .dimmed()
            );
        }
    }

    for d in &records {
        for (algo, hash) in &d.hashes {
            lines.push(if bsd {
                sums::bsd_line(*algo, hash, &d.path)
            } else {
                sums::gnu_line(hash, &d.path)
            });
        }
    }

    let stdout = io::stdout();
    let mut out = stdout.lock();
    if cli.json {
        #[derive(Serialize)]
        struct J<'a> {
            path: &'a str,
            size: u64,
            algorithm: Algorithm,
            hash: &'a str,
        }
        let list: Vec<J> = records
            .iter()
            .flat_map(|d| {
                d.hashes.iter().map(move |(a, h)| J {
                    path: &d.path,
                    size: d.size,
                    algorithm: *a,
                    hash: h,
                })
            })
            .collect();
        writeln!(out, "{}", serde_json::to_string_pretty(&list)?)?;
    } else if !(cli.quiet && cli.output.is_some()) {
        for d in &records {
            for (algo, hash) in &d.hashes {
                if bsd {
                    writeln!(
                        out,
                        "{} ({}) = {}",
                        algo.tag().dimmed(),
                        d.path,
                        hash.cyan()
                    )?;
                } else if d.path.contains(['\\', '\n', '\r']) {
                    writeln!(out, "{}", sums::gnu_line(hash, &d.path))?;
                } else {
                    writeln!(out, "{}  {}", hash.cyan(), d.path)?;
                }
            }
        }
    }
    if let Some(path) = &cli.output {
        let mut text = lines.join("\n");
        text.push('\n');
        std::fs::write(path, text).with_context(|| format!("cannot write {}", path.display()))?;
        if !cli.quiet {
            eprintln!(
                "{} {} ({} lines)",
                "wrote".green().bold(),
                path.display(),
                lines.len()
            );
        }
    }
    Ok(if failures == 0 { 0 } else { 1 })
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Verdict {
    Ok,
    Failed,
    Missing,
    Unreadable,
}

#[derive(Serialize)]
struct CheckResult {
    file: String,
    path: String,
    algorithm: Algorithm,
    status: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    actual: Option<String>,
}

fn resolve(entry: &Expected, sums_file: &Path) -> PathBuf {
    let p = PathBuf::from(&entry.path);
    if p.is_absolute() {
        return p;
    }
    // Paths are looked up next to the checksum file first (release folders), then relative
    // to the current directory (what GNU coreutils does).
    match sums_file.parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(dir) if !dir.join(&p).exists() && p.exists() => p,
        Some(dir) => dir.join(p),
        None => p,
    }
}

fn check(cli: &Cli, forced: Option<Algorithm>) -> Result<i32> {
    let mut jobs: Vec<(PathBuf, Expected)> = Vec::new();
    for file in &cli.check {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("cannot read {}", file.display()))?;
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let hint = forced.or_else(|| Algorithm::from_file_name(&name));
        let entries = sums::parse(&text, hint).with_context(|| format!("{}", file.display()))?;
        if entries.is_empty() {
            bail!("{} contains no checksum lines", file.display());
        }
        jobs.extend(entries.into_iter().map(|e| (file.clone(), e)));
    }
    let total: u64 = jobs
        .iter()
        .filter_map(|(f, e)| std::fs::metadata(resolve(e, f)).ok().map(|m| m.len()))
        .sum();
    let show_progress = !cli.no_progress && io::stderr().is_terminal();
    let pb = hashing::progress_bar(total, jobs.len(), show_progress);
    let results: Vec<CheckResult> = jobs
        .par_iter()
        .map(|(file, e)| {
            let path = resolve(e, file);
            let base = CheckResult {
                file: hashing::portable(file),
                path: e.path.clone(),
                algorithm: e.algo,
                status: Verdict::Missing,
                actual: None,
            };
            if !path.is_file() {
                return base;
            }
            match std::fs::File::open(&path)
                .and_then(|f| hashing::hash_reader(f, &[e.algo], &|n| pb.inc(n)))
            {
                Ok(mut h) => {
                    let actual = h.remove(0);
                    CheckResult {
                        status: if actual == e.hash {
                            Verdict::Ok
                        } else {
                            Verdict::Failed
                        },
                        actual: Some(actual),
                        ..base
                    }
                }
                Err(_) => CheckResult {
                    status: Verdict::Unreadable,
                    ..base
                },
            }
        })
        .collect();
    pb.finish_and_clear();

    let mut results = results;
    if cli.ignore_missing {
        results.retain(|r| r.status != Verdict::Missing);
        if results.is_empty() {
            if !cli.status {
                eprintln!(
                    "{} no file was verified (all are missing)",
                    "error:".red().bold()
                );
            }
            return Ok(1);
        }
    }
    let count = |v: Verdict| results.iter().filter(|r| r.status == v).count();
    let (ok, failed, missing, unreadable) = (
        count(Verdict::Ok),
        count(Verdict::Failed),
        count(Verdict::Missing),
        count(Verdict::Unreadable),
    );
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if cli.status {
        // exit code only
    } else if cli.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&results)?)?;
    } else {
        for r in &results {
            let label = match r.status {
                Verdict::Ok if cli.quiet => continue,
                Verdict::Ok => "OK".green().bold(),
                Verdict::Failed => "FAILED".red().bold(),
                Verdict::Missing => "MISSING".yellow().bold(),
                Verdict::Unreadable => "UNREADABLE".yellow().bold(),
            };
            writeln!(
                out,
                "{label:>10}  {}  {}",
                r.path,
                r.algorithm.to_string().dimmed()
            )?;
        }
        let mut parts = vec![format!("{ok} OK").green().to_string()];
        if failed > 0 {
            parts.push(format!("{failed} FAILED").red().bold().to_string());
        }
        if missing > 0 {
            parts.push(format!("{missing} missing").yellow().to_string());
        }
        if unreadable > 0 {
            parts.push(format!("{unreadable} unreadable").yellow().to_string());
        }
        writeln!(out, "\n{} {}", "●".bold(), parts.join(" · "))?;
    }
    Ok(if ok == results.len() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_algorithms() {
        let cli = Cli::try_parse_from(["hashit", "-a", "md5,blake3", "-a", "md5", "f"]).unwrap();
        assert_eq!(dedup(&cli.algos), [Algorithm::Md5, Algorithm::Blake3]);
        let cli = Cli::try_parse_from(["hashit", "f"]).unwrap();
        assert!(cli.algos.is_empty());
        assert!(Cli::try_parse_from(["hashit"]).is_err());
        assert!(Cli::try_parse_from(["hashit", "-c", "SUMS", "f"]).is_err());
    }

    #[test]
    fn resolves_relative_to_the_sums_file() {
        let e = Expected {
            algo: Algorithm::Sha256,
            hash: String::new(),
            path: "a/b.txt".into(),
            line: 1,
        };
        assert_eq!(
            resolve(&e, Path::new("dist/SHA256SUMS")),
            Path::new("dist/a/b.txt")
        );
        assert_eq!(resolve(&e, Path::new("SHA256SUMS")), Path::new("a/b.txt"));
    }
}
