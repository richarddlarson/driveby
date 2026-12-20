//! `driveby publish` (spec 12 §7, D-013, D-075): sends the published folder (`published/`, the
//! redacted copies [`crate::report::published`] keeps) to the one target `[publish]` names.
//!
//! - **rsync** runs the system's `rsync`, over the system's `ssh` with a key and a `known_hosts`
//!   file used only for this, or to a local folder;
//! - **git** keeps a clone in `state/publish/git/`, commits the folder there (one commit a day:
//!   later runs the same day amend it), and pushes it with `--force` to the configured branch;
//! - **s3** uploads changed files to the bucket with signed requests ([`s3`]), and deletes the
//!   ones gone.
//!
//! Every program runs from a fixed path with fixed arguments and a cleared environment, never
//! through a shell, and nothing from traffic is ever in an argument (D-039). The folder is first
//! copied, as hard links, while the report writers' lock is held, so a run writing reports never
//! changes what is being sent.

pub mod s3;

use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use driveby_config::file::{PublishConfig, PublishTarget};
use driveby_config::{Config, escape};
use driveby_record::{Micros, now_micros};
use serde::{Deserialize, Serialize};

use crate::pipeline;
use crate::report::published::FOLDER;

/// How long `driveby publish` waits for a run writing reports.
const LOCK_WAIT: Duration = Duration::from_secs(120);

/// The most files a published folder holds before publishing refuses it.
const MAX_FILES: usize = 200_000;

/// Where the programs are looked for: never `$PATH`.
const BIN: [&str; 3] = ["/usr/bin", "/bin", "/usr/local/bin"];

/// The `PATH` the programs get (git runs `ssh` and its helpers by name).
const PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// What `driveby publish` did (`state/last-publish.json`, shown by `driveby status`).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct LastPublish {
    /// When it started.
    pub started: Micros,
    /// When it finished.
    pub finished: Micros,
    /// The target.
    pub target: String,
    /// What it did, in a few words.
    pub done: String,
    /// What went wrong, if anything.
    pub error: Option<String>,
}

/// The folder publishing works in.
fn work_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("state").join("publish")
}

fn folder(path: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o750)
        .create(path)
}

/// A program by name from [`BIN`].
fn program(name: &str) -> Result<PathBuf, String> {
    BIN.iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{name} is not installed"))
}

/// Runs `command` (already given its arguments) with a cleared environment plus `env`, and
/// returns its standard output; its error output, escaped and shortened, on failure.
fn run(mut command: Command, env: &[(&str, &str)]) -> Result<String, String> {
    command
        .env_clear()
        .env("PATH", PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in env {
        command.env(name, value);
    }
    let name = Path::new(command.get_program())
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let output = command.output().map_err(|e| format!("{name}: {e}"))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let tail = lines
        .get(lines.len().saturating_sub(4)..)
        .unwrap_or_default();
    let mut message = tail.join("; ");
    if message.len() > 600 {
        let mut cut = 600;
        while !message.is_char_boundary(cut) {
            cut -= 1;
        }
        message.truncate(cut);
    }
    Err(format!(
        "{name} failed ({}): {}",
        output.status,
        escape(&message)
    ))
}

/// The `ssh` command rsync and git run: the key and host keys given, nothing from `~/.ssh` or
/// `/etc/ssh`, no questions. The paths were checked to be plain (`config::validate`), so the
/// line splits where it should.
fn ssh_command(key: &Path, known_hosts: &Path) -> Result<String, String> {
    let ssh = program("ssh")?;
    Ok(format!(
        "{} -F /dev/null -i {} -o IdentitiesOnly=yes -o BatchMode=yes \
         -o StrictHostKeyChecking=yes -o UserKnownHostsFile={} -o GlobalKnownHostsFile=/dev/null \
         -o ConnectTimeout=30 -o ServerAliveInterval=30",
        ssh.display(),
        key.display(),
        known_hosts.display()
    ))
}

/// Makes `to` a copy of `from` made of hard links (copies, across file systems), leaving the
/// names in `keep` at its top alone. Returns the files linked.
pub fn snapshot(from: &Path, to: &Path, keep: &[&str]) -> io::Result<usize> {
    folder(to)?;
    for entry in std::fs::read_dir(to)? {
        let entry = entry?;
        let name = entry.file_name();
        if keep.iter().any(|k| name == *k) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    let mut count = 0;
    link_tree(from, to, 0, &mut count)?;
    Ok(count)
}

fn link_tree(from: &Path, to: &Path, depth: usize, count: &mut usize) -> io::Result<()> {
    if depth > 8 {
        return Ok(());
    }
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        // Temporary files being written, and anything else hidden, stay behind.
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let kind = entry.file_type()?;
        let target = to.join(&name);
        if kind.is_dir() {
            folder(&target)?;
            link_tree(&entry.path(), &target, depth + 1, count)?;
        } else if kind.is_file() {
            *count += 1;
            if *count > MAX_FILES {
                return Err(io::Error::other(format!(
                    "more than {MAX_FILES} files to publish"
                )));
            }
            if std::fs::hard_link(entry.path(), &target).is_err() {
                std::fs::copy(entry.path(), &target)?;
            }
        }
    }
    Ok(())
}

/// Sends `snapshot` with rsync.
fn rsync(publish: &PublishConfig, snapshot: &Path) -> Result<String, String> {
    let r = &publish.rsync;
    let mut command = Command::new(program("rsync")?);
    command.args([
        "--recursive",
        "--times",
        "--perms",
        "--chmod=D755,F644",
        "--delete",
        "--delay-updates",
        "--protect-args",
        "--timeout=300",
        "--stats",
    ]);
    if driveby_config::validate::ssh_destination(&r.destination).is_some() {
        let (Some(key), Some(hosts)) = (&r.key_file, &r.known_hosts) else {
            return Err("publish.rsync needs key_file and known_hosts".to_owned());
        };
        command.arg("-e").arg(ssh_command(key, hosts)?);
    }
    let mut source = snapshot.as_os_str().to_owned();
    source.push("/");
    command.arg(source).arg("--").arg(&r.destination);
    let out = run(command, &[])?;
    let sent = out
        .lines()
        .find_map(|l| l.strip_prefix("Number of regular files transferred: "))
        .map_or_else(|| "?".to_owned(), |n| n.trim().replace(',', ""));
    Ok(format!("{sent} files sent"))
}

/// The environment git runs in: no configuration but ours, no questions, only the SSH and local
/// transports.
fn git_env<'a>(home: &'a str, ssh: Option<&'a str>) -> Vec<(&'a str, &'a str)> {
    let mut env = vec![
        ("HOME", home),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_ALLOW_PROTOCOL", "ssh:file"),
        ("TZ", "UTC"),
    ];
    if let Some(ssh) = ssh {
        env.push(("GIT_SSH_COMMAND", ssh));
    }
    env
}

/// Commits `snapshot` (the clone's work tree) and pushes it. `today` is the UTC date: a commit
/// made earlier the same day is amended, so the history has one commit a day.
fn git(publish: &PublishConfig, clone: &Path, today: &str) -> Result<String, String> {
    let g = &publish.git;
    let git = program("git")?;
    let home = clone
        .parent()
        .unwrap_or(clone)
        .to_string_lossy()
        .into_owned();
    let local = !(driveby_config::validate::ssh_destination(&g.remote).is_some()
        || g.remote.starts_with("ssh://"));
    let ssh = if local {
        None
    } else {
        let (Some(key), Some(hosts)) = (&g.key_file, &g.known_hosts) else {
            return Err("publish.git needs key_file and known_hosts".to_owned());
        };
        Some(ssh_command(key, hosts)?)
    };
    let env = git_env(&home, ssh.as_deref());
    let git_in = |args: &[&str]| -> Result<String, String> {
        let mut command = Command::new(&git);
        command
            .arg("-C")
            .arg(clone)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=DriveBy",
                "-c",
                "user.email=driveby@localhost",
                "-c",
                "protocol.ext.allow=never",
            ])
            .args(args);
        run(command, &env)
    };
    if !clone.join(".git").is_dir() {
        git_in(&["init", "--quiet"])?;
    }
    git_in(&["config", "remote.origin.url", &g.remote])?;
    std::fs::write(clone.join(".nojekyll"), b"").map_err(|e| format!(".nojekyll: {e}"))?;
    git_in(&["add", "--all"])?;
    // The last commit's message names its day (not its clock time, which a test can't pin).
    let head = git_in(&["log", "-1", "--format=%H %s"]).ok();
    let head = head.as_deref().map(str::trim).filter(|h| !h.is_empty());
    let changed = git_in(&["diff", "--cached", "--quiet"]).is_err() || head.is_none();
    let message = format!("DriveBy reports, {today}");
    let done = if !changed {
        "unchanged"
    } else if head.is_some_and(|h| h.ends_with(&message)) {
        git_in(&[
            "commit",
            "--quiet",
            "--amend",
            "--no-verify",
            "-m",
            &message,
        ])?;
        "amended today's commit"
    } else {
        git_in(&["commit", "--quiet", "--no-verify", "-m", &message])?;
        "committed"
    };
    let now = git_in(&["rev-parse", "HEAD"])?;
    let now = now.trim();
    let pushed_file = clone.parent().unwrap_or(clone).join("git-pushed");
    let pushed = std::fs::read_to_string(&pushed_file).unwrap_or_default();
    if pushed.trim() == now {
        return Ok(format!("{done}; nothing new to push"));
    }
    let refspec = format!("HEAD:refs/heads/{}", g.branch);
    git_in(&["push", "--quiet", "--force", "origin", &refspec])?;
    std::fs::write(&pushed_file, now).map_err(|e| format!("git-pushed: {e}"))?;
    Ok(format!("{done} and pushed to {}", g.branch))
}

/// Sends the published folder to `config`'s target. `today` is the UTC date (for git).
pub fn send(config: &Config, today: &str) -> Result<String, String> {
    let data_dir = &config.storage.data_dir;
    let published = data_dir.join(FOLDER);
    if !published.join("index.html").is_file() {
        return Err("nothing to publish yet: `driveby run` writes the published copies".to_owned());
    }
    let work = work_dir(data_dir);
    folder(&work).map_err(|e| format!("state/publish: {e}"))?;
    let target = match config.publish.target {
        PublishTarget::Git => work.join("git"),
        _ => work.join("snapshot"),
    };
    {
        // The copy is made while no run writes reports.
        let _lock = crate::report::lock_reports(data_dir, LOCK_WAIT)?;
        snapshot(&published, &target, &[".git"])
            .map_err(|e| format!("copying the published folder: {e}"))?;
    }
    match config.publish.target {
        PublishTarget::None => Err("publishing is off ([publish] target)".to_owned()),
        PublishTarget::Rsync => rsync(&config.publish, &target),
        PublishTarget::Git => git(&config.publish, &target, today),
        PublishTarget::S3 => {
            let net = crate::egress::Https::new(&config.feeds.user_agent)?;
            s3::sync(
                &config.publish.s3,
                &target,
                &work.join("s3.json"),
                &net,
                now_micros(),
            )
        }
    }
}

fn target_name(target: PublishTarget) -> &'static str {
    match target {
        PublishTarget::None => "none",
        PublishTarget::Rsync => "rsync",
        PublishTarget::Git => "git",
        PublishTarget::S3 => "s3",
    }
}

/// `driveby publish`.
pub fn run_command(config: &Config) -> ExitCode {
    if config.publish.target == PublishTarget::None {
        eprintln!("driveby publish: publishing is off; set [publish] target (spec 12 §7)");
        return ExitCode::from(2);
    }
    let data_dir = &config.storage.data_dir;
    let _lock = match pipeline::lock_named(data_dir, "publish.lock") {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            eprintln!("driveby publish: another publish is running");
            return ExitCode::from(3);
        }
        Err(e) => {
            eprintln!(
                "driveby publish: state/publish.lock: {}",
                escape(&e.to_string())
            );
            return ExitCode::FAILURE;
        }
    };
    let started = now_micros();
    let today = jiff::Timestamp::now().strftime("%Y-%m-%d").to_string();
    let result = send(config, &today);
    let target = target_name(config.publish.target);
    let last = LastPublish {
        started,
        finished: now_micros(),
        target: target.to_owned(),
        done: result.as_ref().map_or_else(|_| String::new(), Clone::clone),
        error: result.as_ref().err().cloned(),
    };
    if let Ok(json) = serde_json::to_vec(&last) {
        let _ = crate::report::write_file(&data_dir.join("state/last-publish.json"), &json);
    }
    match result {
        Ok(done) => {
            println!("driveby publish: {target}: {}", escape(&done));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("driveby publish: {target}: {}", escape(&e));
            ExitCode::FAILURE
        }
    }
}

/// The last publish, if any.
pub fn last_publish(data_dir: &Path) -> Option<LastPublish> {
    let bytes = std::fs::read(data_dir.join("state/last-publish.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("driveby-publish-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn site(dir: &Path, pages: &[(&str, &str)]) {
        let _ = std::fs::remove_dir_all(dir);
        for (path, body) in pages {
            let file = dir.join(path);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, body).unwrap();
        }
    }

    #[test]
    fn a_snapshot_is_the_folder_as_it_was() {
        let dir = temp("snapshot");
        let from = dir.join("published");
        site(
            &from,
            &[
                ("index.html", "i"),
                ("latest/24h.html", "a"),
                ("latest/.24h.html.tmp", "half"),
            ],
        );
        let to = dir.join("snap");
        std::fs::create_dir_all(to.join(".git")).unwrap();
        std::fs::write(to.join("old.html"), "x").unwrap();
        assert_eq!(snapshot(&from, &to, &[".git"]).unwrap(), 2);
        assert!(to.join(".git").is_dir() && !to.join("old.html").exists());
        assert!(!to.join("latest/.24h.html.tmp").exists());
        // The writer replaces a page by renaming a new file over it: the copy keeps the old one.
        std::fs::write(from.join("latest/new.tmp"), "b").unwrap();
        std::fs::rename(from.join("latest/new.tmp"), from.join("latest/24h.html")).unwrap();
        assert_eq!(
            std::fs::read_to_string(to.join("latest/24h.html")).unwrap(),
            "a"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rsync_mirrors_the_folder() {
        if program("rsync").is_err() {
            eprintln!("rsync isn't installed; skipped");
            return;
        }
        let dir = temp("rsync");
        let snap = dir.join("snap");
        site(&snap, &[("index.html", "i"), ("runs/a.html", "a")]);
        let dest = dir.join("www");
        let mut publish = PublishConfig::default();
        publish.rsync.destination = dest.display().to_string();
        assert_eq!(rsync(&publish, &snap).unwrap(), "2 files sent");
        // rsync compares sizes and times; a page written again is never both the same size and
        // written in the same second, as it is in this test.
        site(&snap, &[("index.html", "jj")]);
        rsync(&publish, &snap).unwrap();
        assert_eq!(
            std::fs::read_to_string(dest.join("index.html")).unwrap(),
            "jj"
        );
        assert!(!dest.join("runs/a.html").exists(), "deleted there too");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_commits_once_a_day_and_pushes() {
        if program("git").is_err() {
            eprintln!("git isn't installed; skipped");
            return;
        }
        let dir = temp("git");
        let remote = dir.join("site.git");
        let git_bin = program("git").unwrap();
        let mut init = Command::new(&git_bin);
        init.args(["init", "--quiet", "--bare"]).arg(&remote);
        run(init, &[]).unwrap();
        let mut publish = PublishConfig::default();
        publish.git.remote = remote.display().to_string();
        publish.git.branch = "gh-pages".to_owned();
        let clone = dir.join("work/git");
        std::fs::create_dir_all(&clone).unwrap();

        site(&dir.join("pub"), &[("index.html", "1")]);
        snapshot(&dir.join("pub"), &clone, &[".git"]).unwrap();
        assert_eq!(
            git(&publish, &clone, "2026-12-19").unwrap(),
            "committed and pushed to gh-pages"
        );
        // Unchanged: nothing to do.
        snapshot(&dir.join("pub"), &clone, &[".git"]).unwrap();
        assert_eq!(
            git(&publish, &clone, "2026-12-19").unwrap(),
            "unchanged; nothing new to push"
        );
        // Changed the same day: one commit still.
        site(
            &dir.join("pub"),
            &[("index.html", "2"), ("runs/x.html", "x")],
        );
        snapshot(&dir.join("pub"), &clone, &[".git"]).unwrap();
        assert_eq!(
            git(&publish, &clone, "2026-12-19").unwrap(),
            "amended today's commit and pushed to gh-pages"
        );
        let log = |remote: &Path| {
            let mut c = Command::new(&git_bin);
            c.arg("--git-dir")
                .arg(remote)
                .args(["log", "--format=%s", "gh-pages"]);
            run(c, &[("TZ", "UTC")]).unwrap()
        };
        assert_eq!(log(&remote), "DriveBy reports, 2026-12-19\n");
        // The next day: a second commit.
        site(&dir.join("pub"), &[("index.html", "3")]);
        snapshot(&dir.join("pub"), &clone, &[".git"]).unwrap();
        git(&publish, &clone, "2026-12-20").unwrap();
        assert_eq!(
            log(&remote),
            "DriveBy reports, 2026-12-20\nDriveBy reports, 2026-12-19\n"
        );
        let mut show = Command::new(&git_bin);
        show.arg("--git-dir")
            .arg(&remote)
            .args(["ls-tree", "-r", "--name-only", "gh-pages"]);
        assert_eq!(run(show, &[]).unwrap(), ".nojekyll\nindex.html\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
