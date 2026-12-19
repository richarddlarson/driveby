//! The value types of the configuration file: sizes (`64KiB`), durations (`15s`), disk amounts
//! (`80%` or a size), retention (`forever` or a duration), and address ranges (`10.0.0.0/8`).

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A number of bytes, written as text: `"512"`, `"512B"`, `64KiB`, `8MiB`, `1GiB`, `2MB` (powers of 1000 for `KB`,
/// `MB`, `GB`, `TB`; of 1024 for `KiB`, `MiB`, `GiB`, `TiB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Size(pub u64);

impl TryFrom<String> for Size {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl FromStr for Size {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let (number, unit) = split_number(text);
        let multiplier: u64 = match unit {
            "" | "B" => 1,
            "KB" => 1_000,
            "MB" => 1_000_000,
            "GB" => 1_000_000_000,
            "TB" => 1_000_000_000_000,
            "KiB" => 1 << 10,
            "MiB" => 1 << 20,
            "GiB" => 1 << 30,
            "TiB" => 1 << 40,
            _ => {
                return Err(format!(
                    "{text:?} is not a size such as \"64KiB\" or \"2MB\""
                ));
            }
        };
        number
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(multiplier))
            .map(Size)
            .ok_or_else(|| format!("{text:?} is not a size such as \"64KiB\" or \"2MB\""))
    }
}

impl fmt::Display for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (unit, size) in [("GiB", 1u64 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)] {
            if self.0 >= size && self.0.is_multiple_of(size) {
                return write!(f, "{}{unit}", self.0 / size);
            }
        }
        write!(f, "{}B", self.0)
    }
}

/// A duration in milliseconds: `500ms`, `15s`, `5m`, `6h`, `14d`, `2w`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct Duration(pub u64);

impl Duration {
    /// The duration as a `std` duration.
    pub const fn std(self) -> std::time::Duration {
        std::time::Duration::from_millis(self.0)
    }
}

impl TryFrom<String> for Duration {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl FromStr for Duration {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        let (number, unit) = split_number(text);
        let multiplier: u64 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "w" => 604_800_000,
            _ => {
                return Err(format!(
                    "{text:?} is not a duration such as \"15s\" or \"14d\""
                ));
            }
        };
        number
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(multiplier))
            .map(Duration)
            .ok_or_else(|| format!("{text:?} is not a duration such as \"15s\" or \"14d\""))
    }
}

impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (unit, ms) in [
            ("d", 86_400_000),
            ("h", 3_600_000),
            ("m", 60_000),
            ("s", 1_000),
        ] {
            if self.0 >= ms && self.0.is_multiple_of(ms) {
                return write!(f, "{}{unit}", self.0 / ms);
            }
        }
        write!(f, "{}ms", self.0)
    }
}

/// Part of a filesystem: a percentage of its size (`80%`) or a size (`200GiB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub enum DiskAmount {
    /// A percentage of the filesystem's size, 1–99.
    Percent(u8),
    /// A number of bytes.
    Bytes(Size),
}

impl DiskAmount {
    /// The amount in bytes, for a filesystem of `total` bytes.
    pub fn bytes(self, total: u64) -> u64 {
        match self {
            DiskAmount::Percent(p) => total / 100 * u64::from(p),
            DiskAmount::Bytes(size) => size.0,
        }
    }
}

impl TryFrom<String> for DiskAmount {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        if let Some(number) = text.strip_suffix('%') {
            return match number.parse::<u8>() {
                Ok(p @ 1..=99) => Ok(DiskAmount::Percent(p)),
                _ => Err(format!("{text:?} is not a percentage from 1% to 99%")),
            };
        }
        text.parse().map(DiskAmount::Bytes)
    }
}

/// How long raw data is kept: `forever` or a duration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub enum Keep {
    /// Kept until the disk budget needs the space (D-015).
    Forever,
    /// Kept this long.
    For(Duration),
}

impl TryFrom<String> for Keep {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        if text == "forever" {
            Ok(Keep::Forever)
        } else {
            text.parse().map(Keep::For)
        }
    }
}

/// An address range: an address and a prefix length (`192.0.2.0/24`, `2001:db8::/32`); a bare
/// address is a range of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct IpRange {
    /// The range's first address (host bits are zero).
    pub address: IpAddr,
    /// The prefix length.
    pub prefix: u8,
}

impl IpRange {
    /// Whether the range contains `address` (IPv4 ranges don't contain IPv6 addresses).
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address) {
            (IpAddr::V4(net), IpAddr::V4(a)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

impl TryFrom<String> for IpRange {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        let invalid = || format!("{text:?} is not an address or range such as \"192.0.2.0/24\"");
        let (address, prefix) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text.as_str(), None),
        };
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().map_err(|_| invalid())?
            }
            Some(_) => return Err(invalid()),
            None => max,
        };
        if prefix > max {
            return Err(invalid());
        }
        let range = IpRange { address, prefix };
        // Host bits must be zero, so the range means what it says.
        let first = match address {
            IpAddr::V4(a) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V4((u32::from(a) & mask).into())
            }
            IpAddr::V6(a) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                IpAddr::V6((u128::from(a) & mask).into())
            }
        };
        if first != address {
            return Err(format!(
                "{text:?} has host bits set; did you mean {first}/{prefix}?"
            ));
        }
        Ok(range)
    }
}

impl fmt::Display for IpRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

/// A port or a range of ports, as a router's port-forwarding page writes them: `22` or
/// `"10000-10100"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(try_from = "PortText", into = "PortText")]
pub struct PortSpan {
    /// The first port.
    pub first: u16,
    /// The last port (the first, for one port).
    pub last: u16,
}

impl PortSpan {
    /// How many ports the span covers.
    pub fn len(&self) -> u32 {
        u32::from(self.last) - u32::from(self.first) + 1
    }

    /// Never true: a span covers at least one port.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Whether the span covers `port`.
    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }

    /// Whether two spans share a port.
    pub fn overlaps(&self, other: &PortSpan) -> bool {
        self.first <= other.last && other.first <= self.last
    }
}

/// How a [`PortSpan`] is written: a number, or text for a range.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum PortText {
    One(u16),
    Range(String),
}

impl TryFrom<PortText> for PortSpan {
    type Error = String;
    fn try_from(text: PortText) -> Result<Self, String> {
        match text {
            PortText::One(port) => Ok(PortSpan {
                first: port,
                last: port,
            }),
            PortText::Range(text) => {
                let invalid =
                    || format!("{text:?} is not a port or a range such as \"10000-10100\"");
                let number = |t: &str| {
                    if t.is_empty() || t.len() > 5 || !t.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(invalid());
                    }
                    t.parse::<u16>().map_err(|_| invalid())
                };
                let (a, b) = text.split_once('-').unwrap_or((&text, &text));
                let (first, last) = (number(a)?, number(b)?);
                if first > last {
                    return Err(format!(
                        "{text:?}: the range's first port is after its last"
                    ));
                }
                Ok(PortSpan { first, last })
            }
        }
    }
}

impl From<PortSpan> for PortText {
    fn from(span: PortSpan) -> PortText {
        if span.first == span.last {
            PortText::One(span.first)
        } else {
            PortText::Range(span.to_string())
        }
    }
}

impl fmt::Display for PortSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

impl fmt::Display for DiskAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiskAmount::Percent(p) => write!(f, "{p}%"),
            DiskAmount::Bytes(size) => size.fmt(f),
        }
    }
}

impl fmt::Display for Keep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Keep::Forever => f.write_str("forever"),
            Keep::For(duration) => duration.fmt(f),
        }
    }
}

/// Each unit serializes as the text it is written as (for `driveby config show`).
macro_rules! into_text {
    ($($t:ty),*) => {$(
        impl From<$t> for String {
            fn from(value: $t) -> String {
                value.to_string()
            }
        }
    )*};
}
into_text!(Size, Duration, DiskAmount, Keep, IpRange);

fn split_number(text: &str) -> (&str, &str) {
    let at = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    (text.get(..at).unwrap_or(""), text.get(at..).unwrap_or(""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_spans() {
        #[derive(Deserialize)]
        struct T {
            p: PortSpan,
        }
        let read = |text: &str| toml::from_str::<T>(&format!("p = {text}")).map(|t| t.p);
        assert_eq!(
            read("22").unwrap(),
            PortSpan {
                first: 22,
                last: 22
            }
        );
        let range = read("\"10000-10100\"").unwrap();
        assert_eq!((range.first, range.last, range.len()), (10000, 10100, 101));
        assert_eq!(range.to_string(), "10000-10100");
        assert!(range.contains(10050) && !range.contains(9999));
        assert!(range.overlaps(&PortSpan {
            first: 10100,
            last: 10200
        }));
        assert!(!range.overlaps(&PortSpan {
            first: 10101,
            last: 10200
        }));
        assert_eq!(read("\"443\"").unwrap().to_string(), "443");
        for bad in [
            "\"9-1\"",
            "\"1-\"",
            "\"a-b\"",
            "\"1-70000\"",
            "\" 1-2\"",
            "70000",
            "-1",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sizes() {
        assert_eq!("64KiB".parse::<Size>(), Ok(Size(65_536)));
        assert_eq!("2MB".parse::<Size>(), Ok(Size(2_000_000)));
        assert_eq!("512".parse::<Size>(), Ok(Size(512)));
        for bad in [
            "",
            "KiB",
            "1.5MiB",
            "-1",
            "64 KiB",
            "64kib",
            "99999999999999999999TiB",
        ] {
            assert!(bad.parse::<Size>().is_err(), "{bad}");
        }
        assert_eq!(Size(16 << 20).to_string(), "16MiB");
    }

    #[test]
    fn durations() {
        assert_eq!("15s".parse::<Duration>(), Ok(Duration(15_000)));
        assert_eq!("14d".parse::<Duration>(), Ok(Duration(14 * 86_400_000)));
        assert_eq!("500ms".parse::<Duration>(), Ok(Duration(500)));
        for bad in ["", "15", "s", "1.5s", "15 s", "15S", "1y"] {
            assert!(bad.parse::<Duration>().is_err(), "{bad}");
        }
        assert_eq!(Duration(60_000).to_string(), "1m");
    }

    #[test]
    fn disk_amounts_and_retention() {
        assert_eq!(
            DiskAmount::try_from("80%".to_owned()),
            Ok(DiskAmount::Percent(80))
        );
        assert_eq!(DiskAmount::Percent(80).bytes(1000), 800);
        assert_eq!(
            DiskAmount::try_from("1GiB".to_owned()).unwrap().bytes(0),
            1 << 30
        );
        assert!(DiskAmount::try_from("0%".to_owned()).is_err());
        assert!(DiskAmount::try_from("100%".to_owned()).is_err());
        assert_eq!(Keep::try_from("forever".to_owned()), Ok(Keep::Forever));
        assert_eq!(
            Keep::try_from("400d".to_owned()),
            Ok(Keep::For(Duration(400 * 86_400_000)))
        );
    }

    #[test]
    fn ranges() {
        let r = IpRange::try_from("10.0.0.0/8".to_owned()).unwrap();
        assert!(r.contains("10.200.0.1".parse().unwrap()));
        assert!(!r.contains("11.0.0.1".parse().unwrap()));
        assert!(!r.contains("::ffff:10.0.0.1".parse().unwrap()));
        let v6 = IpRange::try_from("fd00::/8".to_owned()).unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        let one = IpRange::try_from("203.0.113.9".to_owned()).unwrap();
        assert_eq!(one.prefix, 32);
        let all = IpRange::try_from("0.0.0.0/0".to_owned()).unwrap();
        assert!(all.contains("192.0.2.1".parse().unwrap()));
        for bad in [
            "10.0.0.1/8",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "host",
            "::/129",
        ] {
            assert!(IpRange::try_from(bad.to_owned()).is_err(), "{bad}");
        }
    }
}
