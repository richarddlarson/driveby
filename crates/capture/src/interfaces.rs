//! Which interfaces to read and what their frames look like, read from the kernel at start-up
//! (before the sandbox): the default route's interface (`/proc/net/route`, then
//! `/proc/net/ipv6_route`), each interface's index and type (`/sys/class/net`), and the
//! ephemeral port range (`/proc/sys/net/ipv4/ip_local_port_range`).

use std::fs;
use std::path::Path;

use crate::filter::Link;

/// An interface to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// Its name (validated by the configuration check, or read from the kernel).
    pub name: String,
    /// Its index.
    pub index: u32,
    /// What its frames start with.
    pub link: Link,
}

/// `ARPHRD_ETHER`, `ARPHRD_LOOPBACK` (Ethernet headers), and `ARPHRD_NONE` (`tun`, WireGuard).
fn link(kind: u32) -> Option<Link> {
    match kind {
        1 | 772 => Some(Link::Ethernet),
        65534 => Some(Link::RawIp),
        _ => None,
    }
}

/// The interface of the IPv4 default route with the lowest metric, from `/proc/net/route`.
pub fn default_route_v4(table: &str) -> Option<String> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (name, destination, metric, mask) = (
                fields.first()?,
                fields.get(1)?,
                fields.get(6)?,
                fields.get(7)?,
            );
            (*destination == "00000000" && *mask == "00000000").then(|| {
                (
                    metric.parse::<u64>().unwrap_or(u64::MAX),
                    (*name).to_owned(),
                )
            })
        })
        .min()
        .map(|(_, name)| name)
}

/// The interface of the IPv6 default route with the lowest metric, from `/proc/net/ipv6_route`.
pub fn default_route_v6(table: &str) -> Option<String> {
    table
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (destination, prefix, metric, name) = (
                fields.first()?,
                fields.get(1)?,
                fields.get(5)?,
                fields.get(9)?,
            );
            (destination.bytes().all(|b| b == b'0') && *prefix == "00" && *name != "lo").then(
                || {
                    (
                        u64::from_str_radix(metric, 16).unwrap_or(u64::MAX),
                        (*name).to_owned(),
                    )
                },
            )
        })
        .min()
        .map(|(_, name)| name)
}

/// The ephemeral range, from `ip_local_port_range` ("32768\t60999").
pub fn parse_port_range(text: &str) -> Option<(u16, u16)> {
    let mut parts = text.split_whitespace().map(str::parse::<u16>);
    let (low, high) = (parts.next()?.ok()?, parts.next()?.ok()?);
    (low <= high).then_some((low, high))
}

/// This host's ephemeral port range.
pub fn ephemeral_range() -> Result<(u16, u16), String> {
    let path = "/proc/sys/net/ipv4/ip_local_port_range";
    let text = fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    parse_port_range(&text).ok_or_else(|| format!("{path}: not a port range"))
}

fn read_number(path: &Path) -> Result<u32, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    text.trim()
        .parse()
        .map_err(|_| format!("{}: not a number", path.display()))
}

/// The interfaces named in the configuration, or the default route's if none are.
pub fn resolve(names: &[String]) -> Result<Vec<Interface>, String> {
    let names = if names.is_empty() {
        let v4 = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let v6 = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
        let name = default_route_v4(&v4)
            .or_else(|| default_route_v6(&v6))
            .ok_or_else(|| {
                "there is no default route to take the interface from; set [capture] interfaces"
                    .to_owned()
            })?;
        vec![name]
    } else {
        names.to_vec()
    };
    names
        .into_iter()
        .map(|name| {
            let dir = Path::new("/sys/class/net").join(&name);
            if !dir.exists() {
                return Err(format!(
                    "there is no interface {}",
                    driveby_config::escape(&name)
                ));
            }
            let index = read_number(&dir.join("ifindex"))?;
            let kind = read_number(&dir.join("type"))?;
            let link = link(kind).ok_or_else(|| {
                format!(
                    "interface {}: its link type ({kind}) isn't supported (Ethernet, loopback, \
                     and tun/WireGuard are)",
                    driveby_config::escape(&name)
                )
            })?;
            Ok(Interface { name, index, link })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_route_is_found() {
        let v4 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                  wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
                  eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                  eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(default_route_v4(v4).as_deref(), Some("eth0"));
        assert_eq!(default_route_v4("Iface\tDestination\n"), None);
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 ens3\n\
                  00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        assert_eq!(default_route_v6(v6).as_deref(), Some("ens3"));
    }

    #[test]
    fn port_ranges_parse() {
        assert_eq!(parse_port_range("32768\t60999\n"), Some((32768, 60999)));
        assert_eq!(parse_port_range("1024 65535"), Some((1024, 65535)));
        assert_eq!(parse_port_range("60999 32768"), None);
        assert_eq!(parse_port_range("x"), None);
    }

    #[test]
    fn link_types() {
        assert_eq!(link(1), Some(Link::Ethernet));
        assert_eq!(link(772), Some(Link::Ethernet));
        assert_eq!(link(65534), Some(Link::RawIp));
        assert_eq!(link(32), None);
    }
}
