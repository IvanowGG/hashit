use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use tempfile::TempDir;

const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const ABC_MD5: &str = "900150983cd24fb0d6963f7d28e17f72";
const ABC_B3: &str = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn hashit(dir: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("hashit").unwrap();
    cmd.current_dir(dir.path()).args(["--color", "never"]);
    cmd
}

fn tree() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("data/sub")).unwrap();
    fs::write(dir.path().join("data/abc.txt"), "abc").unwrap();
    fs::write(dir.path().join("data/empty.txt"), "").unwrap();
    fs::write(
        dir.path().join("data/sub/big.bin"),
        vec![7u8; 3 * 1024 * 1024],
    )
    .unwrap();
    fs::write(dir.path().join("data/.hidden"), "secret").unwrap();
    dir
}

#[test]
fn help_has_examples() {
    let dir = tempfile::tempdir().unwrap();
    hashit(&dir)
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Examples:"))
        .stdout(predicate::str::contains("--check"));
}

#[test]
fn sha256_output_is_coreutils_compatible() {
    let dir = tree();
    hashit(&dir)
        .arg("data/abc.txt")
        .assert()
        .success()
        .stdout(format!("{ABC_SHA256}  data/abc.txt\n"));
}

#[test]
fn directories_are_walked_in_order_without_hidden_files() {
    let dir = tree();
    let out = hashit(&dir)
        .arg("data")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = String::from_utf8(out).unwrap();
    let paths: Vec<&str> = text
        .lines()
        .map(|l| l.split_once("  ").unwrap().1)
        .collect();
    assert_eq!(
        paths,
        ["data/abc.txt", "data/empty.txt", "data/sub/big.bin"]
    );
    assert!(text.contains(EMPTY_SHA256));
    let out = hashit(&dir)
        .args(["-H", "data"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(String::from_utf8(out).unwrap().lines().count(), 4);
}

#[test]
fn several_algorithms_use_bsd_tags() {
    let dir = tree();
    hashit(&dir)
        .args(["-a", "md5,blake3", "data/abc.txt"])
        .assert()
        .success()
        .stdout(format!(
            "MD5 (data/abc.txt) = {ABC_MD5}\nBLAKE3 (data/abc.txt) = {ABC_B3}\n"
        ));
}

#[test]
fn string_and_stdin() {
    let dir = tempfile::tempdir().unwrap();
    hashit(&dir)
        .args(["-s", "abc", "-a", "md5"])
        .assert()
        .success()
        .stdout(format!("{ABC_MD5}  -\n"));
    hashit(&dir)
        .arg("-")
        .write_stdin("abc")
        .assert()
        .success()
        .stdout(format!("{ABC_SHA256}  -\n"));
}

#[test]
fn json_output() {
    let dir = tree();
    let out = hashit(&dir)
        .args(["--json", "-a", "sha1", "data/abc.txt"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v[0]["algorithm"], "sha1");
    assert_eq!(v[0]["hash"], "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(v[0]["size"], 3);
}

#[test]
fn create_then_verify_and_detect_tampering() {
    let dir = tree();
    hashit(&dir)
        .args(["data", "-o", "data/SHA256SUMS", "-q"])
        .assert()
        .success()
        .stdout("");
    let sums = fs::read_to_string(dir.path().join("data/SHA256SUMS")).unwrap();
    assert_eq!(sums.lines().count(), 3, "{sums}");
    // Paths relative to the current directory work (GNU style) ...
    hashit(&dir)
        .args(["-c", "data/SHA256SUMS"])
        .assert()
        .success()
        .stdout(predicate::str::contains("OK  data/abc.txt"));
    // ... and so do paths relative to the checksum file (release-folder style).
    fs::write(
        dir.path().join("data/SHA256SUMS"),
        sums.replace("data/", ""),
    )
    .unwrap();

    hashit(&dir)
        .args(["-c", "data/SHA256SUMS"])
        .assert()
        .success()
        .stdout(predicate::str::contains("OK  abc.txt"))
        .stdout(predicate::str::contains("3 OK"));

    fs::write(dir.path().join("data/abc.txt"), "abd").unwrap();
    fs::remove_file(dir.path().join("data/empty.txt")).unwrap();
    hashit(&dir)
        .args(["-c", "data/SHA256SUMS", "--quiet"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("FAILED  abc.txt"))
        .stdout(predicate::str::contains("MISSING  empty.txt"))
        .stdout(predicate::str::contains("OK  sub/big.bin").not())
        .stdout(predicate::str::contains("1 OK · 1 FAILED · 1 missing"));
}

#[test]
fn verifies_bsd_and_blake3_by_file_name() {
    let dir = tree();
    fs::write(
        dir.path().join("data/B3SUMS"),
        format!("{ABC_B3}  abc.txt\n"),
    )
    .unwrap();
    hashit(&dir)
        .args(["-c", "data/B3SUMS"])
        .assert()
        .success()
        .stdout(predicate::str::contains("blake3"));
    fs::write(
        dir.path().join("data/mixed.txt"),
        format!("MD5 (abc.txt) = {ABC_MD5}\nSHA256 (empty.txt) = {EMPTY_SHA256}\n"),
    )
    .unwrap();
    let out = hashit(&dir)
        .args(["-c", "data/mixed.txt", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v[0]["algorithm"], "md5");
    assert_eq!(v[0]["status"], "ok");
    assert_eq!(v[1]["status"], "ok");
}

#[test]
fn output_file_is_not_hashed_into_itself() {
    let dir = tree();
    for _ in 0..2 {
        hashit(&dir)
            .args(["data", "-o", "data/SUMS", "-q"])
            .assert()
            .success();
    }
    let sums = fs::read_to_string(dir.path().join("data/SUMS")).unwrap();
    assert!(!sums.contains("SUMS"), "{sums}");
}

#[test]
fn errors() {
    let dir = tree();
    hashit(&dir)
        .arg("nope.txt")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("no such file"));
    hashit(&dir)
        .args(["-a", "crc32", "data"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid value"));
    fs::write(dir.path().join("bad.sums"), "this is not a checksum\n").unwrap();
    hashit(&dir)
        .args(["-c", "bad.sums"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("line 1"));
}

#[test]
fn ignore_missing_and_status() {
    let dir = tree();
    hashit(&dir)
        .args(["data/abc.txt", "data/empty.txt", "-o", "SUMS", "-q"])
        .assert()
        .success();
    fs::remove_file(dir.path().join("data/empty.txt")).unwrap();
    hashit(&dir)
        .args(["-c", "SUMS", "--ignore-missing"])
        .assert()
        .success()
        .stdout(predicate::str::contains("OK  data/abc.txt"))
        .stdout(predicate::str::contains("empty.txt").not());
    hashit(&dir)
        .args(["-c", "SUMS", "--status"])
        .assert()
        .code(1)
        .stdout("");
    hashit(&dir)
        .args(["-c", "SUMS", "--status", "--ignore-missing"])
        .assert()
        .success()
        .stdout("");
    fs::remove_file(dir.path().join("data/abc.txt")).unwrap();
    hashit(&dir)
        .args(["-c", "SUMS", "--ignore-missing"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no file was verified"));
    hashit(&dir).args(["--status", "data"]).assert().failure();
}
