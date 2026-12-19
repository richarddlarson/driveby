//! A report page (spec 12 §4, §6; D-021, D-073): the data as JSON that can't close its element,
//! the UI's two files beside it or inlined, and a Content Security Policy that allows nothing else.

use base64::Engine as _;
use sha2::{Digest as _, Sha256};

/// The report UI, built by `cargo xtask ui` (D-022).
pub const APP_JS: &[u8] = include_bytes!("../../../../ui/dist/app.js");
/// Its styles.
pub const APP_CSS: &[u8] = include_bytes!("../../../../ui/dist/app.css");

/// The UI's two files, named by their content.
pub struct Assets {
    /// `app-<hash>.js`.
    pub js_name: String,
    /// `app-<hash>.css`.
    pub css_name: String,
}

fn hex12(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .take(6)
        .fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn csp_hash(bytes: &[u8]) -> String {
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(bytes))
    )
}

impl Assets {
    /// The names of the built-in UI's files.
    pub fn built_in() -> Assets {
        Assets {
            js_name: format!("app-{}.js", hex12(APP_JS)),
            css_name: format!("app-{}.css", hex12(APP_CSS)),
        }
    }
}

/// JSON that can sit inside `<script type="application/json">`: `<`, `>`, `&`, U+2028, and
/// U+2029 escaped. They can only appear inside JSON strings, where `\uXXXX` means the same.
pub fn escape_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len() + json.len() / 16);
    for c in json.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// Text for HTML: `&`, `<`, `>`, `"`, and `'` escaped.
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The policy every page carries (spec 12 §6). `'self'` is the report's own folder tree when
/// served, and its own files from `file://`; a standalone page allows only its inlined script
/// and styles, by hash.
fn policy(script: &str, style: &str) -> String {
    format!(
        "default-src 'none'; script-src {script}; style-src {style}; img-src 'self' data:; \
         font-src 'none'; connect-src 'none'; media-src 'none'; object-src 'none'; \
         frame-src 'none'; worker-src 'none'; manifest-src 'none'; form-action 'none'; \
         base-uri 'none'"
    )
}

/// How a page reaches the UI.
pub enum Ui<'a> {
    /// Files in a folder, by a relative path ending in `/` (`../assets/`).
    Linked {
        /// The folder.
        base: &'a str,
        /// The files' names.
        assets: &'a Assets,
    },
    /// Inlined, for one file to send to someone.
    Standalone,
}

/// The page; with `noindex`, it asks search engines not to index it (published copies).
pub fn page(title: &str, data_json: &str, ui: &Ui<'_>, noindex: bool) -> String {
    let robots = if noindex {
        "<meta name=\"robots\" content=\"noindex, nofollow\">\n"
    } else {
        ""
    };
    let data = escape_json(data_json);
    let title = escape_html(title);
    let (csp, head, body) = match ui {
        Ui::Linked { base, assets } => (
            policy("'self'", "'self'"),
            format!(
                "<link rel=\"stylesheet\" href=\"{}{}\">",
                escape_html(base),
                escape_html(&assets.css_name)
            ),
            format!(
                "<script src=\"{}{}\"></script>",
                escape_html(base),
                escape_html(&assets.js_name)
            ),
        ),
        Ui::Standalone => {
            let js = String::from_utf8_lossy(APP_JS);
            let css = String::from_utf8_lossy(APP_CSS);
            (
                policy(&csp_hash(js.as_bytes()), &csp_hash(css.as_bytes())),
                format!("<style>{css}</style>"),
                format!("<script>{js}</script>"),
            )
        }
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\" data-mode=\"dark\" data-style=\"dashboard\">\n<head>\n\
         <meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n{robots}\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"color-scheme\" content=\"dark light\">\n\
         <title>{title}</title>\n{head}\n\
         <script type=\"application/json\" id=\"driveby-data\">{data}</script>\n\
         </head>\n<body>\n<div id=\"app\"><noscript><p>This report needs JavaScript.</p>\
         </noscript></div>\n{body}\n</body>\n</html>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_cannot_close_its_element() {
        let json = serde_json::to_string(&serde_json::json!({
            "a": "</script><script>alert(1)</script>",
            "b": "<!-- & \u{2028}\u{2029}",
        }))
        .unwrap();
        let escaped = escape_json(&json);
        for bad in ["<", ">", "&", "\u{2028}", "\u{2029}"] {
            assert!(!escaped.contains(bad), "{bad}");
        }
        let back: serde_json::Value = serde_json::from_str(&escaped).unwrap();
        assert_eq!(back["a"], "</script><script>alert(1)</script>");
        assert_eq!(back["b"], "<!-- & \u{2028}\u{2029}");
    }

    #[test]
    fn the_ui_can_be_inlined() {
        // An inlined script ends at the first `</script`, whatever its case, and `<script` after
        // a `<!--` hides the next one (HTML's "script data double escaped" state), so neither may
        // appear; Svelte's `<!---->` placeholders are harmless without them. A style ends at the
        // first `</style`.
        let js = String::from_utf8_lossy(APP_JS).to_ascii_lowercase();
        assert!(!js.contains("</script"));
        assert!(!js.contains("<script"));
        // The HTML parser changes NUL and CR inside a script, which would break its hash.
        assert!(!APP_JS.contains(&0) && !APP_JS.contains(&b'\r'));
        let css = String::from_utf8_lossy(APP_CSS).to_ascii_lowercase();
        assert!(!css.contains("</style"));
    }

    #[test]
    fn the_viewer_sends_the_same_policy() {
        // The Caddyfile's header is the linked pages' policy, which a header can also lock out
        // of frames (spec 12 §8).
        let caddyfile = include_str!("../../../../deploy/caddy/Caddyfile");
        let header = format!(
            "Content-Security-Policy \"{}; frame-ancestors 'none'\"",
            policy("'self'", "'self'")
        );
        assert!(caddyfile.contains(&header), "{header}");
        assert!(!caddyfile.contains("browse"), "no folder listings");
    }

    #[test]
    fn pages_allow_only_their_own_files() {
        let assets = Assets::built_in();
        let linked = page(
            "a <b>",
            "{}",
            &Ui::Linked {
                base: "../assets/",
                assets: &assets,
            },
            false,
        );
        assert!(!linked.contains("noindex"));
        assert!(linked.contains("<title>a &lt;b&gt;</title>"));
        assert!(linked.contains("script-src 'self';"));
        let csp = |page: &str| {
            let start = page.find("content=\"default-src").unwrap();
            page[start..start + page[start..].find("\">").unwrap()].to_owned()
        };
        assert!(!csp(&linked).contains("unsafe"));
        assert!(linked.contains(&format!("src=\"../assets/{}\"", assets.js_name)));
        let standalone = page("t", "{}", &Ui::Standalone, true);
        assert!(standalone.contains("<meta name=\"robots\" content=\"noindex, nofollow\">"));
        assert!(standalone.contains("script-src 'sha256-"));
        assert!(!standalone.contains("'self'; style"));
        assert!(!csp(&standalone).contains("unsafe"));
    }
}
