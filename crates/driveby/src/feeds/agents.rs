//! User agents → families (D-072): ai.robots.txt names AI crawlers and agents, uap-core names
//! browsers, tools, and libraries, and `crawler-user-agents` names other crawlers.
//! A user agent is the client's claim, never proof: the families describe, and only a published
//! address range verifies a crawler (spec 11 §6). Patterns come from feeds, so each is compiled
//! with size limits and matched in linear time; one that won't compile is skipped and counted.

use aho_corasick::{AhoCorasick, MatchKind};
use driveby_parse::feed;
use serde::Deserialize;

/// The largest compiled pattern.
const PATTERN_SIZE: usize = 1 << 20;
/// The longest family name kept.
const MAX_FAMILY: usize = 60;
/// The longest user agent matched (the rest is ignored).
pub const MAX_AGENT: usize = 1024;

/// A family: what kind of client, and its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Family {
    /// An AI crawler or agent (ai.robots.txt): its token and operator.
    Ai(String, String),
    /// Another crawler (crawler-user-agents).
    Crawler(String),
    /// A browser, tool, or library (uap-core).
    Client(String),
}

impl Family {
    /// The `ua_family` key: `ai:GPTBot`, `crawler:AhrefsBot`, `curl`.
    pub fn key(&self) -> String {
        match self {
            Family::Ai(name, _) => format!("ai:{name}"),
            Family::Crawler(name) => format!("crawler:{name}"),
            Family::Client(name) => name.clone(),
        }
    }
}

fn bytes_regex(pattern: &str, nocase: bool) -> Option<regex::bytes::Regex> {
    regex::bytes::RegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(nocase)
        .size_limit(PATTERN_SIZE)
        .dfa_size_limit(PATTERN_SIZE)
        .build()
        .ok()
}

/// A family name as kept: printable, at most [`MAX_FAMILY`] bytes.
fn clean(text: &str) -> String {
    let kept: String = text
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_owned();
    let mut end = kept.len().min(MAX_FAMILY);
    while !kept.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    kept.get(..end).unwrap_or_default().to_owned()
}

/// ai.robots.txt.
pub struct AiAgents {
    names: Vec<feed::AiAgent>,
    matcher: AhoCorasick,
}

impl AiAgents {
    /// From `robots.json`; the entries read.
    pub fn new(data: &[u8]) -> Result<(AiAgents, usize), String> {
        let (names, _) = feed::ai_agents(data).map_err(|e| e.to_string())?;
        let matcher = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostLongest)
            .build(names.iter().map(|a| a.name.as_str()))
            .map_err(|e| e.to_string())?;
        let n = names.len();
        Ok((AiAgents { names, matcher }, n))
    }

    fn find(&self, agent: &[u8]) -> Option<Family> {
        let m = self.matcher.find(agent)?;
        let a = self.names.get(m.pattern().as_usize())?;
        Some(Family::Ai(clean(&a.name), clean(&a.operator)))
    }
}

/// `crawler-user-agents`.
pub struct Crawlers {
    names: Vec<String>,
    set: regex::bytes::RegexSet,
}

impl Crawlers {
    /// From the JSON; the patterns compiled.
    pub fn new(data: &[u8]) -> Result<(Crawlers, usize), String> {
        let (list, _) = feed::crawler_agents(data).map_err(|e| e.to_string())?;
        // Each pattern is checked alone, so one bad pattern leaves out only itself.
        let usable: Vec<feed::Crawler> = list
            .into_iter()
            .filter(|c| bytes_regex(&c.pattern, false).is_some())
            .collect();
        let set = regex::bytes::RegexSetBuilder::new(usable.iter().map(|c| c.pattern.as_str()))
            .unicode(false)
            .size_limit(PATTERN_SIZE * 32)
            .dfa_size_limit(PATTERN_SIZE * 32)
            .build()
            .map_err(|e| e.to_string())?;
        let names: Vec<String> = usable.into_iter().map(|c| clean(&c.name)).collect();
        let n = names.len();
        Ok((Crawlers { names, set }, n))
    }

    fn find(&self, agent: &[u8]) -> Option<Family> {
        let i = self.set.matches(agent).iter().next()?;
        Some(Family::Crawler(self.names.get(i)?.clone()))
    }
}

#[derive(Deserialize)]
struct UapFile {
    user_agent_parsers: Vec<UapItem>,
}

#[derive(Deserialize)]
struct UapItem {
    regex: String,
    #[serde(default)]
    regex_flag: Option<String>,
    #[serde(default)]
    family_replacement: Option<String>,
}

/// uap-core's user-agent parsers, tried in order.
pub struct Uap {
    parsers: Vec<(regex::bytes::Regex, Option<String>)>,
}

impl Uap {
    /// From `regexes.yaml`; the parsers compiled.
    pub fn new(data: &[u8]) -> Result<(Uap, usize), String> {
        let text = std::str::from_utf8(data).map_err(|_| "not UTF-8".to_owned())?;
        let mut budget = serde_saphyr::Budget::default();
        budget.max_reader_input_bytes = Some(16 * 1024 * 1024);
        budget.max_aliases = 0;
        budget.max_anchors = 0;
        budget.max_depth = 16;
        budget.max_documents = 1;
        budget.max_nodes = 200_000;
        budget.max_total_scalar_bytes = 8 * 1024 * 1024;
        let mut options = serde_saphyr::Options::default();
        options.budget = Some(budget);
        options.with_snippet = false;
        let file: UapFile = serde_saphyr::from_str_with_options(text, options)
            .map_err(|e| crate::rules::one_line(&e.to_string()))?;
        let parsers: Vec<_> = file
            .user_agent_parsers
            .into_iter()
            .filter(|p| p.regex.len() <= 1000)
            .filter_map(|p| {
                let nocase = p.regex_flag.as_deref() == Some("i");
                Some((bytes_regex(&p.regex, nocase)?, p.family_replacement))
            })
            .collect();
        let n = parsers.len();
        Ok((Uap { parsers }, n))
    }

    fn find(&self, agent: &[u8]) -> Option<Family> {
        for (re, replacement) in &self.parsers {
            let Some(caps) = re.captures(agent) else {
                continue;
            };
            let group = caps
                .get(1)
                .map(|m| String::from_utf8_lossy(m.as_bytes()).into_owned());
            let family = match replacement {
                Some(r) => r.replace("$1", group.as_deref().unwrap_or_default()),
                None => group?,
            };
            let family = clean(&family);
            return (!family.is_empty() && family != "Other").then_some(Family::Client(family));
        }
        None
    }
}

/// Every user-agent list loaded.
#[derive(Default)]
pub struct Agents {
    /// ai.robots.txt.
    pub ai: Option<AiAgents>,
    /// crawler-user-agents.
    pub crawlers: Option<Crawlers>,
    /// uap-core.
    pub uap: Option<Uap>,
}

impl Agents {
    /// The family of `agent`: an AI agent first, then uap-core's name, then a crawler's
    /// (`crawler-user-agents` also lists HTTP libraries such as curl, which uap-core names as
    /// clients).
    pub fn family(&self, agent: &str) -> Option<Family> {
        let bytes = agent.as_bytes();
        let bytes = bytes.get(..MAX_AGENT).unwrap_or(bytes);
        self.ai
            .as_ref()
            .and_then(|a| a.find(bytes))
            .or_else(|| self.uap.as_ref().and_then(|u| u.find(bytes)))
            .or_else(|| self.crawlers.as_ref().and_then(|c| c.find(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_in_order() {
        let (ai, n) = AiAgents::new(
            br#"{"GPTBot":{"operator":"[OpenAI](https://openai.com)"},"ClaudeBot":{"operator":"Anthropic"}}"#,
        )
        .unwrap();
        assert_eq!(n, 2);
        let (crawlers, n) =
            Crawlers::new(br#"[{"pattern":"AhrefsBot"},{"pattern":"[bad"},{"pattern":"GPTBot"}]"#)
                .unwrap();
        assert_eq!(n, 2);
        let (uap, n) = Uap::new(
            b"user_agent_parsers:\n  - regex: '(curl)/(\\d+)'\n  - regex: 'python-requests/(\\d+)'\n    family_replacement: 'Python Requests'\n  - regex: '(?<=x)'\n  - regex: '(HeadlessChrome)'\n    regex_flag: 'i'\nos_parsers:\n  - regex: 'x'\n",
        )
        .unwrap();
        assert_eq!(n, 3, "the lookbehind is skipped");
        let agents = Agents {
            ai: Some(ai),
            crawlers: Some(crawlers),
            uap: Some(uap),
        };
        let key = |ua: &str| agents.family(ua).map(|f| f.key());
        assert_eq!(
            key("Mozilla/5.0 (compatible; GPTBot/1.2)").as_deref(),
            Some("ai:GPTBot")
        );
        assert_eq!(
            agents.family("x claudebot y"),
            Some(Family::Ai("ClaudeBot".into(), "Anthropic".into()))
        );
        assert_eq!(
            key("Mozilla/5.0 (compatible; AhrefsBot/7.0)").as_deref(),
            Some("crawler:AhrefsBot")
        );
        assert_eq!(key("curl/8.5.0").as_deref(), Some("curl"));
        assert_eq!(
            key("python-requests/2.31").as_deref(),
            Some("Python Requests")
        );
        assert_eq!(key("headlesschrome").as_deref(), Some("headlesschrome"));
        assert_eq!(key("nothing known"), None);
        assert!(Uap::new(b"user_agent_parsers: [").is_err());
        assert!(Uap::new(b"a: &x [1]\nb: *x\n").is_err());
    }
}
