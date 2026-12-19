//! The feed parsers over any bytes (the scanner lists, crawler and AI agent lists included) (a feed comes from a third party): they never panic, every
//! network they keep has its host bits clear, and labels stay within their bound.
#![no_main]

use driveby_parse::feed::{self, MAX_LABEL, Net, Nets};
use libfuzzer_sys::fuzz_target;

fn check(nets: Result<Nets, driveby_parse::Error>) {
    if let Ok(nets) = nets {
        for (net, label) in &nets.entries {
            assert!(net.len <= 128);
            assert_eq!(net.addr & !Net::mask(net.len), 0);
            assert!(label.len() <= MAX_LABEL);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    check(feed::address_list(data));
    check(feed::geofeed(data));
    check(feed::prefix_json(data));
    check(feed::aws_json(data));
    check(feed::oracle_json(data));
    check(feed::fastly_json(data));
    check(feed::spamhaus_json(data));
    check(feed::labeled_list(data));
    if let Ok((crawlers, _)) = feed::crawler_agents(data) {
        assert!(crawlers.iter().all(|c| c.pattern.len() <= feed::MAX_PATTERN && !c.name.is_empty()));
    }
    if let Ok((agents, _)) = feed::ai_agents(data) {
        assert!(agents.iter().all(|a| a.operator.len() <= MAX_LABEL && !a.name.starts_with("__")));
    }
    if let Ok((rows, _)) = feed::iptoasn(data) {
        assert!(rows.iter().all(|r| r.start <= r.end && r.asn != 0));
        assert!(rows.windows(2).all(|w| w[0].start <= w[1].start));
    }
    let _ = feed::kev(data);
    let _ = feed::oui(data);
    if let Ok((sigs, _)) = feed::p0f(data) {
        let syn = feed::Syn {
            version: 4,
            ttl: 64,
            window: 65535,
            mss: Some(1460),
            scale: Some(7),
            layout: "mss,sok,ts,nop,ws",
            payload: false,
        };
        let _ = feed::p0f_match(&sigs, &syn);
    }
});
