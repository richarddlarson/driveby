//! Developer tasks for DriveBy (D-035), run as `cargo xtask <task>`:
//!
//! - `gate [--ui]`: the commit gate of spec 04, plus the report UI's checks when `ui/` or the
//!   report's code changed (or with `--ui`).
//! - `ui [--check]`: the report UI's checks, then a rebuild of `ui/dist/` (D-022). With `--check`,
//!   the build goes to a scratch folder and must match the committed `ui/dist/` byte for byte.
//!   Then the browser tests (spec 18 §6, D-073): the report corpus is built in a new folder in
//!   the system's temporary folder (sealing needs a no-replace rename, which some filesystems,
//!   such as ecryptfs, lack) and Playwright opens it in Chromium, Firefox, and `WebKit`
//!   (`DRIVEBY_E2E_BROWSERS`, such as `chromium firefox`, picks fewer).
//! - `units`: `systemd-analyze security` on every unit in `deploy/systemd/`, which must rate each
//!   at most [`MAX_EXPOSURE`] (spec 16 §2, spec 18 §7).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

type Result<T = ()> = std::result::Result<T, String>;

/// The highest `systemd-analyze security` exposure a unit may have, in tenths ("OK" is up to 2.0).
const MAX_EXPOSURE: &str = "20";

const USAGE: &str = "\
Usage: cargo xtask <task>

Tasks:
  gate [--ui]    The commit gate (spec 04); --ui runs the UI checks even if ui/ is unchanged
  ui [--check]   The report UI's checks, a rebuild of ui/dist/ (--check verifies instead), and
                 the browser tests
  units          systemd-analyze security on deploy/systemd/*.service (exposure at most 2.0)
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let flags: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    let outcome = match args.first().map(String::as_str) {
        Some("gate") => only_flags(&flags, &["--ui"]).and_then(|()| gate(flags.contains(&"--ui"))),
        Some("ui") => {
            only_flags(&flags, &["--check"]).and_then(|()| ui(flags.contains(&"--check")))
        }
        Some("units") => only_flags(&flags, &[]).and_then(|()| units(true)),
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::FAILURE
        }
    }
}

fn only_flags(given: &[&str], allowed: &[&str]) -> Result {
    match given.iter().find(|flag| !allowed.contains(flag)) {
        Some(flag) => Err(format!("unknown option {flag}\n\n{USAGE}")),
        None => Ok(()),
    }
}

/// The repository root (the parent of `xtask/`).
fn root() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest
        .parent()
        .map_or(manifest.clone(), Path::to_path_buf)
}

/// Run a program to completion, failing if it fails. The command line is shown first.
fn run(dir: &Path, program: &str, args: &[&str], envs: &[(&str, &Path)]) -> Result {
    println!("→ {program} {}", args.join(" "));
    let mut command = Command::new(program);
    command.args(args).current_dir(dir);
    for (key, value) in envs {
        command.env(key, value);
    }
    let status = command
        .status()
        .map_err(|e| format!("couldn't start {program}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} {} failed ({status})", args.join(" ")))
    }
}

/// Run a program and return its standard output, or `None` if it couldn't run or failed.
fn output(dir: &Path, program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

// ---------------------------------------------------------------------------------------------
// units

/// Rates every service unit; `required` makes a missing `systemd-analyze` an error (CI), otherwise
/// the check is skipped with a note (a development machine without systemd).
fn units(required: bool) -> Result {
    let root = root();
    if output(&root, "systemd-analyze", &["--version"]).is_none() {
        if required {
            return Err("systemd-analyze isn't available".to_owned());
        }
        println!("gate: systemd-analyze isn't available; unit checks skipped");
        return Ok(());
    }
    let dir = root.join("deploy").join("systemd");
    let mut services: Vec<PathBuf> = fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "service"))
        .collect();
    services.sort();
    if services.is_empty() {
        return Err(format!("no units in {}", dir.display()));
    }
    for service in services {
        let path = service.to_string_lossy().into_owned();
        let threshold = format!("--threshold={MAX_EXPOSURE}");
        run(
            &root,
            "systemd-analyze",
            &["security", "--offline=yes", "--no-pager", &threshold, &path],
            &[],
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// gate

fn gate(force_ui: bool) -> Result {
    let root = root();
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let steps: [&[&str]; 5] = [
        &["fmt", "--all", "--check"],
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
        &["test", "--workspace", "--locked"],
        &["deny", "check"],
        &["build", "--release", "--locked"],
    ];
    for step in steps {
        run(&root, &cargo, step, &[])?;
    }
    units(false)?;
    if force_ui || ui_changed(&root) {
        ui(true)?;
    } else {
        println!(
            "gate: ui/ and the report's code are unchanged from origin/main; UI checks skipped \
             (--ui runs them)"
        );
    }
    println!("gate: passed");
    Ok(())
}

/// What the UI checks cover: the UI, and the code that writes report pages (spec 18 §6).
const UI_PATHS: [&str; 2] = ["ui", "crates/driveby/src/report"];

/// Whether [`UI_PATHS`] differ from `origin/main`, in commits or in the working tree. When git
/// can't tell (no `origin/main` yet), the answer is yes, so the checks run.
fn ui_changed(root: &Path) -> bool {
    let mut status = vec!["status", "--porcelain", "--untracked-files=all", "--"];
    status.extend(UI_PATHS);
    let mut diff = vec!["diff", "--name-only", "origin/main...HEAD", "--"];
    diff.extend(UI_PATHS);
    let dirty = output(root, "git", &status);
    let committed = output(root, "git", &diff);
    match (dirty, committed) {
        (Some(dirty), Some(committed)) => !dirty.trim().is_empty() || !committed.trim().is_empty(),
        _ => true,
    }
}

// ---------------------------------------------------------------------------------------------
// ui

fn ui(check_only: bool) -> Result {
    let root = root();
    let ui = root.join("ui");
    check_node(&ui)?;
    run(
        &ui,
        "npm",
        &["ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        &[],
    )?;
    run(&ui, "npm", &["run", "check"], &[])?;
    run(&ui, "npm", &["run", "lint"], &[])?;
    run(&ui, "npm", &["test"], &[])?;
    check_ui_licenses(&root)?;
    if check_only {
        let scratch = root.join("target").join("ui-check");
        run(
            &ui,
            "npm",
            &["run", "build"],
            &[("DRIVEBY_UI_OUT", &scratch)],
        )?;
        compare_dirs(&ui.join("dist"), &scratch)?;
        println!("ui: the committed ui/dist/ matches a fresh build");
    } else {
        run(&ui, "npm", &["run", "build"], &[])?;
        println!("ui: rebuilt ui/dist/ (commit it with the change)");
    }
    browser_tests(&root)
}

/// Builds the report corpus with the committed UI and opens it in the browsers (spec 18 §6).
fn browser_tests(root: &Path) -> Result {
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let fixtures = env::temp_dir().join(format!("driveby-report-fixtures-{}", std::process::id()));
    fs::create_dir(&fixtures)
        .map_err(|e| format!("couldn't create {}: {e}", fixtures.display()))?;
    let result = corpus_in_browsers(root, &cargo, &fixtures);
    let _ = fs::remove_dir_all(&fixtures);
    result?;
    println!("ui: the browser tests passed");
    Ok(())
}

fn corpus_in_browsers(root: &Path, cargo: &str, fixtures: &Path) -> Result {
    let env = [("DRIVEBY_REPORT_FIXTURES", fixtures)];
    run(
        root,
        cargo,
        &[
            "test",
            "--locked",
            "-p",
            "driveby",
            "--bin",
            "driveby",
            "report_corpus",
            "--",
            "--ignored",
        ],
        &env,
    )?;
    let mut args = vec!["playwright", "test"];
    let browsers = env::var("DRIVEBY_E2E_BROWSERS").unwrap_or_default();
    for browser in browsers.split_whitespace() {
        args.extend(["--project", browser]);
    }
    if !browsers.trim().is_empty() {
        println!(
            "ui: browser tests in {} only (DRIVEBY_E2E_BROWSERS)",
            browsers.trim()
        );
    }
    run(&root.join("ui"), "npx", &args, &env)
}

/// Node.js must be the major version in `ui/.node-version` (D-044).
fn check_node(ui: &Path) -> Result {
    let wanted = fs::read_to_string(ui.join(".node-version"))
        .map_err(|e| format!("couldn't read ui/.node-version: {e}"))?;
    let wanted = wanted.trim();
    let found = output(ui, "node", &["--version"]).ok_or(
        "Node.js isn't installed or isn't on PATH; building the report UI needs it (D-044)",
    )?;
    let found = found.trim();
    let major = found
        .trim_start_matches('v')
        .split('.')
        .next()
        .unwrap_or("");
    if major == wanted {
        Ok(())
    } else {
        Err(format!(
            "the report UI needs Node.js {wanted}, found {found} (D-044)"
        ))
    }
}

/// Every production dependency in `ui/package-lock.json` must be under a license that
/// `deny.toml` allows (spec 15 §2). Development-only packages are not shipped and not checked.
fn check_ui_licenses(root: &Path) -> Result {
    let allowed = allowed_licenses(root)?;
    let lock = fs::read_to_string(root.join("ui").join("package-lock.json"))
        .map_err(|e| format!("couldn't read ui/package-lock.json: {e}"))?;
    let lock: serde_json::Value =
        serde_json::from_str(&lock).map_err(|e| format!("ui/package-lock.json: {e}"))?;
    let packages = lock
        .get("packages")
        .and_then(serde_json::Value::as_object)
        .ok_or("ui/package-lock.json has no \"packages\" (lockfile version 3 is expected)")?;
    let mut problems = Vec::new();
    let mut checked = 0;
    for (path, package) in packages {
        let flag =
            |name: &str| package.get(name).and_then(serde_json::Value::as_bool) == Some(true);
        if path.is_empty() || flag("dev") || flag("devOptional") {
            continue;
        }
        checked += 1;
        match package.get("license").and_then(serde_json::Value::as_str) {
            Some(expression) if license_allowed(expression, &allowed) => {}
            Some(expression) => problems.push(format!("{path}: {expression}")),
            None => problems.push(format!("{path}: no license field")),
        }
    }
    if problems.is_empty() {
        println!("ui: {checked} production packages, every license allowed");
        Ok(())
    } else {
        Err(format!(
            "report UI dependencies with licenses spec 15 §2 doesn't allow:\n  {}",
            problems.join("\n  ")
        ))
    }
}

/// The `allow` list of `[licenses]` in `deny.toml`, so the Rust and npm checks share one list.
fn allowed_licenses(root: &Path) -> Result<Vec<String>> {
    let text = fs::read_to_string(root.join("deny.toml"))
        .map_err(|e| format!("couldn't read deny.toml: {e}"))?;
    let section = text
        .split("\n[licenses]\n")
        .nth(1)
        .ok_or("deny.toml has no [licenses] section")?;
    let list = section
        .split("\nallow = [")
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .ok_or("deny.toml's [licenses] has no allow list")?;
    Ok(list
        .lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .map(|item| item.trim_end_matches(',').trim_matches('"').to_owned())
        .filter(|item| !item.is_empty())
        .collect())
}

/// An SPDX expression is allowed if, for `OR`, any side is allowed, and for `AND`, every side.
/// Parentheses are ignored; that is exact for the flat expressions npm packages use.
fn license_allowed(expression: &str, allowed: &[String]) -> bool {
    let flat = expression.replace(['(', ')'], " ");
    flat.split(" OR ").any(|alternative| {
        alternative
            .split(" AND ")
            .all(|id| allowed.iter().any(|a| a == id.trim()))
    })
}

/// The two folders must hold the same files with the same bytes.
fn compare_dirs(committed: &Path, fresh: &Path) -> Result {
    let (a, b) = (list_files(committed)?, list_files(fresh)?);
    let mut problems = Vec::new();
    for (name, bytes) in &a {
        match b.get(name) {
            None => problems.push(format!("{name} is committed but no longer built")),
            Some(other) if other != bytes => problems.push(format!("{name} differs")),
            Some(_) => {}
        }
    }
    problems.extend(
        b.keys()
            .filter(|name| !a.contains_key(*name))
            .map(|name| format!("{name} is built but not committed")),
    );
    if problems.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "ui/dist/ doesn't match a fresh build (run `cargo xtask ui` and commit ui/dist/):\n  {}",
            problems.join("\n  ")
        ))
    }
}

fn list_files(dir: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(current) = pending.pop() {
        let entries = fs::read_dir(&current)
            .map_err(|e| format!("couldn't read {}: {e}", current.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let name = path
                    .strip_prefix(dir)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .into_owned();
                let bytes = fs::read(&path)
                    .map_err(|e| format!("couldn't read {}: {e}", path.display()))?;
                files.insert(name, bytes);
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn license_expressions() {
        let allowed = list(&["MIT", "Apache-2.0", "ISC"]);
        assert!(license_allowed("MIT", &allowed));
        assert!(license_allowed("(MIT OR GPL-3.0)", &allowed));
        assert!(license_allowed("MIT AND ISC", &allowed));
        assert!(!license_allowed("MIT AND GPL-3.0", &allowed));
        assert!(!license_allowed("GPL-3.0", &allowed));
        assert!(!license_allowed("MITx", &allowed));
    }

    #[test]
    fn reads_the_allow_list_from_deny_toml() {
        let allowed = allowed_licenses(&root()).unwrap();
        assert!(allowed.contains(&"MIT".to_owned()), "{allowed:?}");
        assert!(allowed.contains(&"Apache-2.0".to_owned()), "{allowed:?}");
        assert!(
            !allowed.iter().any(|a| a.contains('"') || a.contains(',')),
            "{allowed:?}"
        );
    }
}
