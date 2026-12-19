//! The two accounts (spec 05 §2): `driveby-sensor` runs the sensors, `driveby` the reporter. Read
//! from `/etc/passwd` and `/etc/group`; DriveBy never creates them itself.

use std::path::Path;

/// The sensors' account.
pub const SENSOR: &str = "driveby-sensor";
/// The reporter's account, and the group that may read `raw/`.
pub const REPORTER: &str = "driveby";

/// A user's ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ids {
    /// The user id.
    pub uid: u32,
    /// Its primary group id.
    pub gid: u32,
}

/// The user `name` in a `passwd` file's text.
pub fn user_in(passwd: &str, name: &str) -> Option<Ids> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        match fields.as_slice() {
            [user, _, uid, gid, ..] if *user == name => Some(Ids {
                uid: uid.parse().ok()?,
                gid: gid.parse().ok()?,
            }),
            _ => None,
        }
    })
}

/// The group `name` in a `group` file's text.
pub fn group_in(group: &str, name: &str) -> Option<u32> {
    group.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        match fields.as_slice() {
            [g, _, gid, ..] if *g == name => gid.parse().ok(),
            _ => None,
        }
    })
}

/// Both accounts and the `driveby` group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accounts {
    /// `driveby-sensor`.
    pub sensor: Ids,
    /// `driveby`.
    pub reporter: Ids,
    /// The `driveby` group.
    pub group: u32,
}

impl Accounts {
    /// Reads both accounts from `etc` (normally `/etc`); `Err` names the ones missing.
    pub fn find(etc: &Path) -> Result<Accounts, Vec<&'static str>> {
        let passwd = std::fs::read_to_string(etc.join("passwd")).unwrap_or_default();
        let group = std::fs::read_to_string(etc.join("group")).unwrap_or_default();
        let sensor = user_in(&passwd, SENSOR);
        let reporter = user_in(&passwd, REPORTER);
        let reporter_group = group_in(&group, REPORTER);
        if let (Some(sensor), Some(reporter), Some(group)) = (sensor, reporter, reporter_group) {
            return Ok(Accounts {
                sensor,
                reporter,
                group,
            });
        }
        let mut missing = Vec::new();
        if sensor.is_none() {
            missing.push(SENSOR);
        }
        if reporter.is_none() || reporter_group.is_none() {
            missing.push(REPORTER);
        }
        Err(missing)
    }
}

/// The commands that create the accounts, as the package does (spec 16 §2).
pub fn create_commands(missing: &[&str]) -> Vec<String> {
    missing
        .iter()
        .map(|name| {
            let home = if *name == REPORTER {
                "/var/lib/driveby"
            } else {
                "/nonexistent"
            };
            format!(
                "useradd --system --user-group --no-create-home --home-dir {home} \
                 --shell /usr/sbin/nologin {name}"
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_are_read() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      driveby-sensor:x:998:998::/nonexistent:/usr/sbin/nologin\n\
                      driveby:x:997:997::/var/lib/driveby:/usr/sbin/nologin\n\
                      broken:x:notanumber:1::/:/bin/false\n";
        assert_eq!(user_in(passwd, SENSOR), Some(Ids { uid: 998, gid: 998 }));
        assert_eq!(user_in(passwd, REPORTER), Some(Ids { uid: 997, gid: 997 }));
        assert_eq!(user_in(passwd, "broken"), None);
        assert_eq!(user_in(passwd, "driveby-"), None);
        assert_eq!(group_in("driveby:x:997:\n", REPORTER), Some(997));
        assert_eq!(
            create_commands(&[SENSOR]),
            [
                "useradd --system --user-group --no-create-home --home-dir /nonexistent --shell \
              /usr/sbin/nologin driveby-sensor"
            ]
        );
    }
}
