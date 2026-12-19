//! Step 3 and the resource limits of step 4: the account switch, the capability drop, and
//! `setrlimit`.

use std::io;
use std::path::Path;

use rustix::process::{Resource, Rlimit};
use rustix::thread::{CapabilitySet, CapabilitySets};

use crate::{Error, MAX_FILE_SIZE};

/// The number of threads in this process.
pub fn thread_count() -> io::Result<usize> {
    Ok(std::fs::read_dir("/proc/self/task")?.count())
}

/// Finds an account's uid and gid in the text of `/etc/passwd`. Only an exact name matches.
#[must_use]
pub fn find_account(passwd: &str, name: &str) -> Option<(u32, u32)> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != name {
            return None;
        }
        let _password = fields.next()?;
        let uid = fields.next()?.parse().ok()?;
        let gid = fields.next()?.parse().ok()?;
        Some((uid, gid))
    })
}

/// When running as root (a container without systemd), switches to the sensor account: no
/// supplementary groups, then its gid, then its uid. Switching the uid away from 0 clears the
/// permitted and effective capabilities; [`drop_capabilities`] then makes sure of it.
pub fn switch_account(account: &str, passwd: &Path) -> Result<Option<(String, u32, u32)>, Error> {
    if !rustix::process::geteuid().is_root() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(passwd)
        .map_err(|e| Error::Account(format!("started as root, but {}: {e}", passwd.display())))?;
    let Some((uid, gid)) = find_account(&text, account) else {
        return Err(Error::Account(format!(
            "started as root, and there is no {account} account to switch to \
             (create it, or start the sensor as it)"
        )));
    };
    if uid == 0 || gid == 0 {
        return Err(Error::Account(format!(
            "the {account} account is root's (uid {uid}, gid {gid}); it must be unprivileged"
        )));
    }
    // The bounding set can only be emptied while CAP_SETPCAP is still held.
    clear_bounding_set();
    let (u, g) = (
        rustix::process::Uid::from_raw(uid),
        rustix::process::Gid::from_raw(gid),
    );
    rustix::thread::set_thread_groups(&[])
        .map_err(|e| Error::Step("clearing supplementary groups", e.into()))?;
    rustix::thread::set_thread_res_gid(g, g, g)
        .map_err(|e| Error::Step("switching group", e.into()))?;
    rustix::thread::set_thread_res_uid(u, u, u)
        .map_err(|e| Error::Step("switching user", e.into()))?;
    Ok(Some((account.to_owned(), uid, gid)))
}

/// Removes every capability from the bounding set, if allowed (it takes `CAP_SETPCAP`). Returns
/// whether the set is empty afterwards.
fn clear_bounding_set() -> bool {
    let may = rustix::thread::capabilities(None)
        .is_ok_and(|sets| sets.effective.contains(CapabilitySet::SETPCAP));
    let mut empty = true;
    for bit in 0..64 {
        let one = CapabilitySet::from_bits_retain(1 << bit);
        match rustix::thread::capability_is_in_bounding_set(one) {
            Ok(true) => {
                if !may || rustix::thread::remove_capability_from_bounding_set(one).is_err() {
                    empty = false;
                }
            }
            Ok(false) => {}
            // Past the kernel's last capability.
            Err(_) => break,
        }
    }
    empty
}

/// Drops every capability: the ambient set, the bounding set if possible, then the effective,
/// permitted, and inheritable sets, and checks that they are empty. Returns whether the bounding
/// set is empty.
pub fn drop_capabilities() -> Result<bool, Error> {
    rustix::thread::clear_ambient_capability_set()
        .map_err(|e| Error::Step("clearing ambient capabilities", e.into()))?;
    let bounding = clear_bounding_set();
    let none = CapabilitySets {
        effective: CapabilitySet::empty(),
        permitted: CapabilitySet::empty(),
        inheritable: CapabilitySet::empty(),
    };
    rustix::thread::set_capabilities(None, none)
        .map_err(|e| Error::Step("dropping capabilities", e.into()))?;
    let left = rustix::thread::capabilities(None)
        .map_err(|e| Error::Step("reading capabilities", e.into()))?;
    if !(left.effective.is_empty() && left.permitted.is_empty() && left.inheritable.is_empty()) {
        return Err(Error::Step(
            "dropping capabilities",
            io::Error::other("some capabilities remain"),
        ));
    }
    Ok(bounding)
}

fn set(resource: Resource, name: &'static str, value: u64) -> Result<(), Error> {
    let limit = Rlimit {
        current: Some(value),
        maximum: Some(value),
    };
    rustix::process::setrlimit(resource, limit).map_err(|e| Error::Step(name, e.into()))
}

/// `RLIMIT_NOFILE` (never above the current hard limit, which an unprivileged process can't
/// raise), `RLIMIT_CORE` 0, and `RLIMIT_FSIZE` [`MAX_FILE_SIZE`] with `SIGXFSZ` ignored.
/// `RLIMIT_NPROC` is left alone: it counts every process of the account, and seccomp already
/// refuses to create processes (D-058).
pub fn set_limits(open_files: u64) -> Result<(), Error> {
    let hard = rustix::process::getrlimit(Resource::Nofile).maximum;
    let open_files = hard.map_or(open_files, |hard| open_files.min(hard));
    set(Resource::Nofile, "setting RLIMIT_NOFILE", open_files)?;
    set(Resource::Core, "setting RLIMIT_CORE", 0)?;
    let file_size = rustix::process::getrlimit(Resource::Fsize)
        .maximum
        .map_or(MAX_FILE_SIZE, |hard| MAX_FILE_SIZE.min(hard));
    crate::sys::ignore_file_size_signal().map_err(|e| Error::Step("ignoring SIGXFSZ", e))?;
    set(Resource::Fsize, "setting RLIMIT_FSIZE", file_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_are_found_by_exact_name() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      driveby-sensor-old:x:997:997::/:/usr/sbin/nologin\n\
                      driveby-sensor:x:998:996:DriveBy sensors:/nonexistent:/usr/sbin/nologin\n\
                      broken:x:abc:1::/:\n";
        assert_eq!(find_account(passwd, "driveby-sensor"), Some((998, 996)));
        assert_eq!(find_account(passwd, "root"), Some((0, 0)));
        assert_eq!(find_account(passwd, "driveby"), None);
        assert_eq!(find_account(passwd, "broken"), None);
        assert_eq!(find_account("", "root"), None);
        assert_eq!(find_account("root", "root"), None);
    }
}
