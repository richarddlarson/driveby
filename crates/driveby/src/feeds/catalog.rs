//! The feed catalog (spec 10 §2, D-071): every feed DriveBy can download, where from, how it is
//! read and checked, how often it changes, and its license. It is compiled in; the owner can turn
//! feeds off or on and add their own (`[[feeds.custom]]`) in one of the built-in formats.
//!
//! [`SourceUrl`], the only thing `egress` downloads, is built here and nowhere else (D-028).

use driveby_config::file::{CustomFeed, CustomFormat, CustomKind, FeedsConfig};
use driveby_record::Micros;
use driveby_record::time::UtcMinute;

/// How a feed's file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// A gzip-compressed MMDB file with a city (country, region, city, coordinates).
    CityMmdbGz,
    /// A gzip-compressed MMDB file with AS numbers and organizations.
    AsnMmdbGz,
    /// iptoasn's gzip-compressed TSV.
    IptoasnGz,
    /// One address or network per line.
    AddressList,
    /// A geofeed (RFC 8805).
    Geofeed,
    /// `{"prefixes": [{"ipv4Prefix": …}]}`.
    PrefixJson,
    /// AWS's `ip-ranges.json`.
    AwsJson,
    /// Oracle Cloud's `public_ip_ranges.json`.
    OracleJson,
    /// Fastly's `public-ip-list`.
    FastlyJson,
    /// Spamhaus DROP, JSON Lines.
    SpamhausJson,
    /// CISA's KEV catalog.
    Kev,
    /// p0f's `p0f.fp`.
    P0f,
    /// The IEEE registry's `oui.csv`.
    Oui,
    /// `OpenFilters`' `internet-scanners` archive (a gzip tar): stored as `network scanner` lines.
    ScannersTarGz,
    /// The Nuclei templates archive (a gzip tar): stored as DriveBy's index of their paths.
    NucleiTarGz,
    /// uap-core's `regexes.yaml`.
    Uap,
    /// `crawler-user-agents.json`.
    CrawlerAgents,
    /// ai.robots.txt's `robots.json`.
    AiRobots,
}

impl Format {
    /// Whether the download is gzip-compressed (it is stored uncompressed).
    pub fn gzip(self) -> bool {
        matches!(
            self,
            Format::CityMmdbGz | Format::AsnMmdbGz | Format::IptoasnGz
        )
    }

    /// Whether the download is a gzip tar archive DriveBy reads and stores in its own form.
    pub fn archive(self) -> bool {
        matches!(self, Format::ScannersTarGz | Format::NucleiTarGz)
    }
}

/// What a feed says about an address (or, for the last three, about something else).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// Location.
    Geo,
    /// AS number and organization.
    Asn,
    /// AS number, organization, and country of registration (a second opinion).
    Iptoasn,
    /// Hosted at a cloud or hosting provider (the provider's name).
    Cloud(&'static str),
    /// A verified crawler (its name).
    Crawler(&'static str),
    /// A research scanner (its name; empty when each entry's label names it).
    Scanner(&'static str),
    /// A Tor exit.
    Tor,
    /// Listed on a blocklist (the feed's name is the list's).
    Blocklist,
    /// Exploited CVEs (for the rules, R-014).
    Kev,
    /// Request paths → Nuclei templates and CVEs (R-014).
    Nuclei,
    /// User agents → families, crawlers, AI agents (R-014).
    UserAgents,
    /// TCP SYN signatures → OS guesses.
    P0f,
    /// MAC prefixes → vendors (LAN context).
    Oui,
}

/// One feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Feed {
    /// Its name (`driveby feeds list`, the configuration, `feeds/<name>/`).
    pub name: String,
    /// What it is, in a few words.
    pub title: String,
    /// Where it comes from; `{month}` is the UTC month (`2026-12`).
    url: String,
    /// The hosts a download may be redirected to (the URL's own is always allowed).
    redirects: &'static [&'static str],
    /// How it is read.
    pub format: Format,
    /// What it says.
    pub use_: Use,
    /// Hours between downloads.
    pub refresh_hours: u32,
    /// The fewest entries a good copy has.
    pub min_entries: usize,
    /// The largest download accepted (compressed size for gzip feeds).
    pub max_bytes: u64,
    /// The license or terms.
    pub license: String,
    /// The attribution the license asks for, if any.
    pub attribution: Option<&'static str>,
    /// Whether it is on unless turned off.
    pub default_on: bool,
}

/// A URL `egress` may download: built only from the catalog or the owner's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceUrl {
    url: String,
    hosts: Vec<String>,
}

impl SourceUrl {
    /// The URL.
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// The hosts it and its redirects may reach (lower case).
    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }
}

const MIB: u64 = 1024 * 1024;
const DAY: u32 = 24;

struct Entry {
    name: &'static str,
    title: &'static str,
    url: &'static str,
    redirects: &'static [&'static str],
    format: Format,
    use_: Use,
    refresh_hours: u32,
    min_entries: usize,
    max_mib: u64,
    license: &'static str,
    attribution: Option<&'static str>,
    default_on: bool,
}

const fn feed(
    name: &'static str,
    title: &'static str,
    url: &'static str,
    format: Format,
    use_: Use,
    license: &'static str,
) -> Entry {
    Entry {
        name,
        title,
        url,
        redirects: &[],
        format,
        use_,
        refresh_hours: DAY,
        min_entries: 1,
        max_mib: 16,
        license,
        attribution: None,
        default_on: true,
    }
}

const DBIP: &str = "CC BY 4.0";
const DBIP_CREDIT: Option<&str> = Some("IP geolocation by DB-IP (https://db-ip.com)");
const PUBLISHED: &str = "published by the provider for this use";
const CRAWLER: &str = "published by the operator to verify its crawler";

/// The built-in feeds, in `driveby feeds list` order.
const CATALOG: &[Entry] = &[
    Entry {
        refresh_hours: 7 * DAY,
        min_entries: 1_000_000,
        max_mib: 200,
        attribution: DBIP_CREDIT,
        ..feed(
            "dbip-city",
            "DB-IP IP to City Lite",
            "https://download.db-ip.com/free/dbip-city-lite-{month}.mmdb.gz",
            Format::CityMmdbGz,
            Use::Geo,
            DBIP,
        )
    },
    Entry {
        refresh_hours: 7 * DAY,
        min_entries: 100_000,
        max_mib: 50,
        attribution: DBIP_CREDIT,
        ..feed(
            "dbip-asn",
            "DB-IP IP to ASN Lite",
            "https://download.db-ip.com/free/dbip-asn-lite-{month}.mmdb.gz",
            Format::AsnMmdbGz,
            Use::Asn,
            DBIP,
        )
    },
    Entry {
        min_entries: 100_000,
        max_mib: 64,
        ..feed(
            "iptoasn",
            "iptoasn.com IP to ASN",
            "https://iptoasn.com/data/ip2asn-combined.tsv.gz",
            Format::IptoasnGz,
            Use::Iptoasn,
            "PDDL 1.0",
        )
    },
    Entry {
        // The list changes hourly; a run uses whatever the last download was.
        refresh_hours: 6,
        min_entries: 100,
        ..feed(
            "tor-exits",
            "Tor exit addresses",
            "https://check.torproject.org/torbulkexitlist",
            Format::AddressList,
            Use::Tor,
            "public (The Tor Project)",
        )
    },
    Entry {
        min_entries: 1_000,
        max_mib: 64,
        ..feed(
            "aws",
            "Amazon Web Services ranges",
            "https://ip-ranges.amazonaws.com/ip-ranges.json",
            Format::AwsJson,
            Use::Cloud("aws"),
            PUBLISHED,
        )
    },
    Entry {
        min_entries: 100,
        ..feed(
            "google-cloud",
            "Google Cloud ranges",
            "https://www.gstatic.com/ipranges/cloud.json",
            Format::PrefixJson,
            Use::Cloud("google-cloud"),
            PUBLISHED,
        )
    },
    Entry {
        min_entries: 100,
        ..feed(
            "oracle-cloud",
            "Oracle Cloud ranges",
            "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
            Format::OracleJson,
            Use::Cloud("oracle-cloud"),
            PUBLISHED,
        )
    },
    Entry {
        min_entries: 100,
        redirects: &["www.digitalocean.com"],
        ..feed(
            "digitalocean",
            "DigitalOcean ranges (geofeed)",
            "https://digitalocean.com/geo/google.csv",
            Format::Geofeed,
            Use::Cloud("digitalocean"),
            PUBLISHED,
        )
    },
    Entry {
        min_entries: 100,
        ..feed(
            "linode",
            "Linode (Akamai) ranges (geofeed)",
            "https://geoip.linode.com/",
            Format::Geofeed,
            Use::Cloud("linode"),
            PUBLISHED,
        )
    },
    Entry {
        min_entries: 5,
        ..feed(
            "cloudflare",
            "Cloudflare ranges, IPv4",
            "https://www.cloudflare.com/ips-v4",
            Format::AddressList,
            Use::Cloud("cloudflare"),
            PUBLISHED,
        )
    },
    Entry {
        min_entries: 3,
        ..feed(
            "cloudflare-v6",
            "Cloudflare ranges, IPv6",
            "https://www.cloudflare.com/ips-v6",
            Format::AddressList,
            Use::Cloud("cloudflare"),
            PUBLISHED,
        )
    },
    Entry {
        min_entries: 5,
        ..feed(
            "fastly",
            "Fastly ranges",
            "https://api.fastly.com/public-ip-list",
            Format::FastlyJson,
            Use::Cloud("fastly"),
            PUBLISHED,
        )
    },
    Entry {
        min_entries: 10,
        ..feed(
            "googlebot",
            "Googlebot",
            "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
            Format::PrefixJson,
            Use::Crawler("googlebot"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 10,
        ..feed(
            "google-special",
            "Google special-case crawlers",
            "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json",
            Format::PrefixJson,
            Use::Crawler("google-special"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 10,
        ..feed(
            "google-fetchers",
            "Google user-triggered fetchers",
            "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json",
            Format::PrefixJson,
            Use::Crawler("google-fetchers"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 5,
        ..feed(
            "bingbot",
            "Bingbot",
            "https://www.bing.com/toolbox/bingbot.json",
            Format::PrefixJson,
            Use::Crawler("bingbot"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 5,
        ..feed(
            "applebot",
            "Applebot",
            "https://search.developer.apple.com/applebot.json",
            Format::PrefixJson,
            Use::Crawler("applebot"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 5,
        ..feed(
            "duckduckbot",
            "DuckDuckBot",
            "https://duckduckgo.com/duckduckbot.json",
            Format::PrefixJson,
            Use::Crawler("duckduckbot"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 3,
        ..feed(
            "gptbot",
            "OpenAI GPTBot",
            "https://openai.com/gptbot.json",
            Format::PrefixJson,
            Use::Crawler("gptbot"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 3,
        ..feed(
            "oai-searchbot",
            "OpenAI OAI-SearchBot",
            "https://openai.com/searchbot.json",
            Format::PrefixJson,
            Use::Crawler("oai-searchbot"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 3,
        ..feed(
            "chatgpt-user",
            "OpenAI ChatGPT-User",
            "https://openai.com/chatgpt-user.json",
            Format::PrefixJson,
            Use::Crawler("chatgpt-user"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 1,
        ..feed(
            "ccbot",
            "Common Crawl CCBot",
            "https://index.commoncrawl.org/ccbot.json",
            Format::PrefixJson,
            Use::Crawler("ccbot"),
            CRAWLER,
        )
    },
    Entry {
        min_entries: 500,
        ..feed(
            "spamhaus-drop",
            "Spamhaus DROP, IPv4 (EDROP is part of it)",
            "https://www.spamhaus.org/drop/drop_v4.json",
            Format::SpamhausJson,
            Use::Blocklist,
            "Spamhaus DROP terms (free use)",
        )
    },
    Entry {
        min_entries: 10,
        ..feed(
            "spamhaus-drop-v6",
            "Spamhaus DROP, IPv6",
            "https://www.spamhaus.org/drop/drop_v6.json",
            Format::SpamhausJson,
            Use::Blocklist,
            "Spamhaus DROP terms (free use)",
        )
    },
    Entry {
        min_entries: 1_000,
        ..feed(
            "firehol-level1",
            "FireHOL level 1",
            "https://iplists.firehol.org/files/firehol_level1.netset",
            Format::AddressList,
            Use::Blocklist,
            "per source list (FireHOL)",
        )
    },
    Entry {
        min_entries: 1_000,
        ..feed(
            "firehol-level2",
            "FireHOL level 2",
            "https://iplists.firehol.org/files/firehol_level2.netset",
            Format::AddressList,
            Use::Blocklist,
            "per source list (FireHOL)",
        )
    },
    Entry {
        min_entries: 1_000,
        ..feed(
            "blocklist-de",
            "blocklist.de, all attacks",
            "https://lists.blocklist.de/lists/all.txt",
            Format::AddressList,
            Use::Blocklist,
            "blocklist.de terms (free use)",
        )
    },
    Entry {
        min_entries: 1_000,
        ..feed(
            "cins-army",
            "CINS Army",
            "https://cinsscore.com/list/ci-badguys.txt",
            Format::AddressList,
            Use::Blocklist,
            "CINS Army terms (free use)",
        )
    },
    Entry {
        min_entries: 100,
        ..feed(
            "et-compromised",
            "Emerging Threats compromised hosts",
            "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            Format::AddressList,
            Use::Blocklist,
            "Proofpoint ET Open terms",
        )
    },
    Entry {
        // abuse.ch's list was 4 entries in December 2026 (its last update March 2026): an empty
        // copy is still a good one.
        min_entries: 0,
        ..feed(
            "feodo",
            "abuse.ch Feodo Tracker botnet C2",
            "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
            Format::AddressList,
            Use::Blocklist,
            "CC0 (abuse.ch)",
        )
    },
    Entry {
        min_entries: 1_000,
        ..feed(
            "cisa-kev",
            "CISA Known Exploited Vulnerabilities",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            Format::Kev,
            Use::Kev,
            "public domain (U.S. government work)",
        )
    },
    Entry {
        refresh_hours: 7 * DAY,
        min_entries: 2_000,
        max_mib: 64,
        redirects: &["codeload.github.com"],
        attribution: Some("Nuclei templates by ProjectDiscovery (MIT)"),
        ..feed(
            "nuclei",
            "Nuclei templates (request paths to CVEs)",
            "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz",
            Format::NucleiTarGz,
            Use::Nuclei,
            "MIT",
        )
    },
    Entry {
        min_entries: 500,
        redirects: &["codeload.github.com"],
        ..feed(
            "scanners",
            "OpenFilters research-scanner ranges",
            "https://github.com/OpenFilters/internet-scanners/archive/refs/heads/main.tar.gz",
            Format::ScannersTarGz,
            Use::Scanner(""),
            "Unlicense",
        )
    },
    Entry {
        refresh_hours: 7 * DAY,
        min_entries: 500,
        attribution: Some("uap-core by the ua-parser project (Apache-2.0)"),
        ..feed(
            "uap-core",
            "uap-core user-agent families",
            "https://raw.githubusercontent.com/ua-parser/uap-core/master/regexes.yaml",
            Format::Uap,
            Use::UserAgents,
            "Apache-2.0",
        )
    },
    Entry {
        refresh_hours: 7 * DAY,
        min_entries: 500,
        attribution: Some("crawler-user-agents by Martin Monperrus and contributors (MIT)"),
        ..feed(
            "crawler-agents",
            "Crawler user agents",
            "https://raw.githubusercontent.com/monperrus/crawler-user-agents/master/crawler-user-agents.json",
            Format::CrawlerAgents,
            Use::UserAgents,
            "MIT",
        )
    },
    Entry {
        refresh_hours: 7 * DAY,
        min_entries: 50,
        attribution: Some("ai.robots.txt by its contributors (MIT)"),
        ..feed(
            "ai-robots",
            "AI crawler and agent user agents",
            "https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json",
            Format::AiRobots,
            Use::UserAgents,
            "MIT",
        )
    },
    Entry {
        refresh_hours: 30 * DAY,
        min_entries: 20,
        ..feed(
            "p0f",
            "p0f TCP SYN signatures",
            "https://raw.githubusercontent.com/p0f/p0f/master/p0f.fp",
            Format::P0f,
            Use::P0f,
            "LGPL-2.1 (data, downloaded, never bundled)",
        )
    },
    Entry {
        refresh_hours: 30 * DAY,
        min_entries: 10_000,
        // IEEE refuses the HTTP library's User-Agent (D-071); only useful with LAN context.
        default_on: false,
        ..feed(
            "oui",
            "IEEE OUI registry (MAC vendors)",
            "https://standards-oui.ieee.org/oui/oui.csv",
            Format::Oui,
            Use::Oui,
            "IEEE public listing",
        )
    },
];

fn from_entry(e: &Entry) -> Feed {
    Feed {
        name: e.name.to_owned(),
        title: e.title.to_owned(),
        url: e.url.to_owned(),
        redirects: e.redirects,
        format: e.format,
        use_: e.use_,
        refresh_hours: e.refresh_hours,
        min_entries: e.min_entries,
        max_bytes: e.max_mib.saturating_mul(MIB),
        license: e.license.to_owned(),
        attribution: e.attribution,
        default_on: e.default_on,
    }
}

fn from_custom(c: &CustomFeed) -> Feed {
    let format = match c.format {
        CustomFormat::AddressList => Format::AddressList,
        CustomFormat::Geofeed => Format::Geofeed,
        CustomFormat::PrefixJson => Format::PrefixJson,
    };
    let use_ = match c.kind {
        CustomKind::Blocklist => Use::Blocklist,
        CustomKind::Cloud => Use::Cloud("custom"),
        CustomKind::Crawler => Use::Crawler("custom"),
        CustomKind::Scanner => Use::Scanner("custom"),
    };
    Feed {
        name: c.name.clone(),
        title: format!("{} (yours)", c.name),
        url: c.url.clone(),
        redirects: &[],
        format,
        use_,
        refresh_hours: DAY,
        min_entries: 0,
        max_bytes: 64 * MIB,
        license: "the owner's".to_owned(),
        attribution: None,
        default_on: true,
    }
}

/// Every feed: the built-in ones, then the owner's (a custom feed with a built-in name is left
/// out, and named in the second list).
pub fn all(config: &FeedsConfig) -> (Vec<Feed>, Vec<String>) {
    let mut feeds: Vec<Feed> = CATALOG.iter().map(from_entry).collect();
    let mut clashes = Vec::new();
    for c in &config.custom {
        if feeds.iter().any(|f| f.name == c.name) {
            clashes.push(c.name.clone());
        } else {
            feeds.push(from_custom(c));
        }
    }
    (feeds, clashes)
}

impl Feed {
    /// Whether the configuration has it on.
    pub fn enabled(&self, config: &FeedsConfig) -> bool {
        if config.disabled.contains(&self.name) {
            return false;
        }
        self.default_on || config.enabled.contains(&self.name)
    }

    /// The URLs to try, in order, at `now`: for a monthly file this month's, then last month's
    /// (a new month's file appears some days in).
    pub fn sources(&self, now: Micros) -> Vec<SourceUrl> {
        let urls = if self.url.contains("{month}") {
            let m = UtcMinute::from_micros(now);
            let (py, pm) = if m.month == 1 {
                (m.year.saturating_sub(1), 12)
            } else {
                (m.year, m.month.saturating_sub(1))
            };
            vec![
                self.url
                    .replace("{month}", &format!("{:04}-{:02}", m.year, m.month)),
                self.url.replace("{month}", &format!("{py:04}-{pm:02}")),
            ]
        } else {
            vec![self.url.clone()]
        };
        urls.into_iter()
            .filter_map(|url| {
                let host = host_of(&url)?;
                let mut hosts = vec![host];
                hosts.extend(self.redirects.iter().map(|h| (*h).to_owned()));
                Some(SourceUrl { url, hosts })
            })
            .collect()
    }
}

/// The host of an `https://` URL, lower case; `None` for anything else.
pub fn host_of(url: &str) -> Option<String> {
    if !driveby_config::validate::https_url(url) {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if port.parse::<u16>().is_ok() => h,
        _ => authority,
    };
    Some(host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn micros(year: u32, month: u32) -> Micros {
        UtcMinute {
            year,
            month,
            day: 2,
            hour: 0,
            minute: 0,
        }
        .to_micros()
        .unwrap()
    }

    #[test]
    fn every_feed_is_well_formed() {
        let (feeds, clashes) = all(&FeedsConfig::default());
        assert_eq!(clashes, Vec::<String>::new());
        let mut names = std::collections::BTreeSet::new();
        for f in &feeds {
            assert!(names.insert(f.name.clone()), "{} twice", f.name);
            assert!(
                f.name
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            );
            let sources = f.sources(micros(2026, 12));
            assert!(!sources.is_empty(), "{}", f.name);
            for s in sources {
                assert!(s.as_str().starts_with("https://"), "{}", f.name);
                assert_ne!(s.hosts(), [] as [String; 0]);
            }
            assert!(f.max_bytes > 0 && f.refresh_hours > 0);
        }
    }

    #[test]
    fn monthly_urls_fall_back_a_month() {
        let (feeds, _) = all(&FeedsConfig::default());
        let city = feeds.iter().find(|f| f.name == "dbip-city").unwrap();
        let urls: Vec<String> = city
            .sources(micros(2027, 1))
            .iter()
            .map(|s| s.as_str().to_owned())
            .collect();
        assert_eq!(
            urls,
            [
                "https://download.db-ip.com/free/dbip-city-lite-2027-01.mmdb.gz",
                "https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz"
            ]
        );
    }

    #[test]
    fn the_owner_turns_feeds_on_and_off_and_adds_their_own() {
        let config: FeedsConfig = toml::from_str(
            "disabled = [\"tor-exits\"]\nenabled = [\"oui\"]\n\
             [[custom]]\nname = \"mine\"\nurl = \"https://Example.org:8443/x\"\nformat = \"address-list\"\nkind = \"scanner\"\n\
             [[custom]]\nname = \"aws\"\nurl = \"https://example.org/y\"\nformat = \"geofeed\"\nkind = \"cloud\"\n",
        )
        .unwrap();
        let (feeds, clashes) = all(&config);
        assert_eq!(clashes, ["aws"]);
        let get = |n: &str| feeds.iter().find(|f| f.name == n).unwrap();
        assert!(!get("tor-exits").enabled(&config));
        assert!(get("oui").enabled(&config));
        assert!(!get("oui").enabled(&FeedsConfig::default()));
        let mine = get("mine");
        assert_eq!(mine.use_, Use::Scanner("custom"));
        assert_eq!(mine.sources(0)[0].hosts(), ["example.org"]);
    }

    #[test]
    fn hosts() {
        assert_eq!(
            host_of("https://A.example/x?y").as_deref(),
            Some("a.example")
        );
        assert_eq!(host_of("http://a.example/"), None);
        assert_eq!(host_of("https://u@a.example/"), None);
        assert_eq!(host_of("https://a.example:x/"), None);
    }
}
