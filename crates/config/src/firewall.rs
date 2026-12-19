//! The all-ports redirect table (spec 07 §3, D-025, D-060): what the configuration implies, as an
//! `nft -f` script built from port numbers alone. `driveby firewall` applies it; the sensors never
//! touch the firewall.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::Config;
use crate::file::{CaptureLevel, Protocol};

/// The table's family and name.
pub const TABLE: &str = "inet driveby";

/// What the redirect leaves alone, and where it sends the rest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// Ports never redirected: the listener's own TCP ports, the catch-all port, and
    /// `exclude_ports`.
    pub kept: BTreeSet<u16>,
    /// The listener's catch-all port.
    pub catch_all: u16,
}

impl Plan {
    /// The plan for a configuration, or the capture level's name if it isn't
    /// `all-ports-and-capture`.
    pub fn new(config: &Config) -> Result<Plan, &'static str> {
        let level = config.sensor.capture_level;
        if level != CaptureLevel::AllPortsAndCapture {
            return Err(level.name());
        }
        let catch_all = config.listen.catch_all.port;
        let mut kept: BTreeSet<u16> = config
            .listen
            .port
            .iter()
            .filter(|p| p.protocol == Protocol::Tcp)
            .map(|p| p.port)
            .collect();
        kept.extend(config.sensor.exclude_ports.iter().copied());
        kept.insert(catch_all);
        Ok(Plan { kept, catch_all })
    }

    /// The `nft -f` script that replaces the table in one transaction. Declaring the table before
    /// deleting it makes the delete succeed when there is none.
    pub fn script(&self) -> String {
        let mut script = String::from(
            "# Written by `driveby firewall apply` (spec 07 §3); `driveby firewall remove` \
             deletes it.\n",
        );
        let _ = writeln!(script, "table {TABLE}");
        let _ = writeln!(script, "delete table {TABLE}");
        let _ = writeln!(script, "table {TABLE} {{");
        script.push_str("\tchain prerouting {\n");
        // After `dstnat`, so a mapping made by another table (Docker's published ports) wins.
        script.push_str("\t\ttype nat hook prerouting priority dstnat + 10; policy accept;\n");
        let _ = writeln!(
            script,
            "\t\tiifname != \"lo\" fib daddr type local tcp dport != {{ {} }} ct state new \
             redirect to :{}",
            list(self.kept.iter().copied()),
            self.catch_all
        );
        script.push_str("\t}\n}\n");
        script
    }
}

/// The script that deletes the table, whether or not it exists.
pub fn remove_script() -> String {
    format!("table {TABLE}\ndelete table {TABLE}\n")
}

fn list(ports: impl Iterator<Item = u16>) -> String {
    ports.map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Config {
        crate::parse(text.as_bytes()).unwrap().config
    }

    const ALL_PORTS: &str = r#"[sensor]
capture_level = "all-ports-and-capture"
exclude_ports = [22, 2222]
[[listen.port]]
port = 80
[[listen.port]]
port = 443
[[listen.port]]
port = 53
protocol = "udp"
[listen.catch_all]
port = 65000
"#;

    #[test]
    fn the_plan_keeps_the_listener_and_admin_ports() {
        let plan = Plan::new(&config(ALL_PORTS)).unwrap();
        assert_eq!(plan.kept, BTreeSet::from([22, 80, 443, 2222, 65000]));
        assert_eq!(plan.catch_all, 65000);
        assert_eq!(
            Plan::new(&config("[sensor]\ncapture_level = \"ports-and-capture\"")),
            Err("ports-and-capture")
        );
    }

    #[test]
    fn the_script_replaces_one_table() {
        let script = Plan::new(&config(ALL_PORTS)).unwrap().script();
        assert_eq!(
            script.lines().skip(1).collect::<Vec<_>>(),
            [
                "table inet driveby",
                "delete table inet driveby",
                "table inet driveby {",
                "\tchain prerouting {",
                "\t\ttype nat hook prerouting priority dstnat + 10; policy accept;",
                "\t\tiifname != \"lo\" fib daddr type local tcp dport != { 22, 80, 443, 2222, \
                 65000 } ct state new redirect to :65000",
                "\t}",
                "}",
            ]
        );
        assert_eq!(
            remove_script(),
            "table inet driveby\ndelete table inet driveby\n"
        );
    }
}
