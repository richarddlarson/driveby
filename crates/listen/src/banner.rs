//! Banner mode (spec 06 §3): fixed bytes from the port's preset, sent according to the *timing* and
//! *framing* of what arrives, never its content, and TLS terminated when the client starts a
//! handshake.

use tokio::net::TcpStream;
use tokio::time::sleep_until;

use driveby_config::presets::{Framing, Preset, TlsMode};
use driveby_record::event::Close;

use crate::conn::{Phase, Session, error_close, reached};
use crate::settings::PortSettings;

/// Finds where client messages end (spec 06 §3 step 3).
#[derive(Clone, Copy, Debug)]
pub struct Framer {
    framing: Framing,
    /// How much of `\r\n\r\n` has been matched (HTTP heads).
    matched: u8,
}

impl Framer {
    /// A framer for `framing`.
    pub const fn new(framing: Framing) -> Framer {
        Framer {
            framing,
            matched: 0,
        }
    }

    /// How many messages `data` completes.
    pub fn feed(&mut self, data: &[u8]) -> usize {
        match self.framing {
            Framing::Chunk => usize::from(!data.is_empty()),
            Framing::Line => data.split(|&b| b == b'\n').count() - 1,
            Framing::HttpHead => {
                let mut complete = 0;
                for &b in data {
                    self.matched = match (self.matched, b) {
                        (0 | 2, b'\r') | (1 | 3, b'\n') => self.matched + 1,
                        (_, b'\r') => 1,
                        _ => 0,
                    };
                    if self.matched == 4 {
                        complete += 1;
                        self.matched = 0;
                    }
                }
                complete
            }
        }
    }
}

/// A preset's replies, in order: reply *n* answers message *n*, the last one repeats, and at most
/// `max_replies` are sent.
#[derive(Debug)]
pub struct Script<'p> {
    preset: &'p Preset,
    framer: Framer,
    sent: u32,
}

/// What to do after some received bytes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Answer<'p> {
    /// The replies to send, in order.
    pub replies: Vec<&'p [u8]>,
    /// Whether to close the connection after sending them.
    pub close: bool,
}

impl<'p> Script<'p> {
    /// The script of `preset`.
    pub fn new(preset: &'p Preset) -> Script<'p> {
        Script {
            preset,
            framer: Framer::new(preset.framing),
            sent: 0,
        }
    }

    /// The replies due after receiving `data`.
    pub fn received(&mut self, data: &[u8]) -> Answer<'p> {
        let mut answer = Answer::default();
        let messages = self.framer.feed(data);
        let preset: &'p Preset = self.preset;
        for _ in 0..messages {
            if self.sent >= preset.max_replies {
                break;
            }
            let index = (self.sent as usize).min(preset.replies.len().saturating_sub(1));
            let Some(reply) = preset.replies.get(index) else {
                break;
            };
            answer.replies.push(reply);
            self.sent += 1;
            if preset.close_after_reply {
                answer.close = true;
                break;
            }
        }
        answer
    }

    /// Replies sent so far.
    pub fn sent(&self) -> u32 {
        self.sent
    }
}

/// Serves one connection in banner mode.
pub(crate) async fn serve(
    stream: &TcpStream,
    session: &mut Session<'_>,
    port: &PortSettings,
) -> Close {
    let Some(preset) = port.preset.as_deref() else {
        return crate::conn::silent(stream, session).await;
    };
    let first = match first_byte(stream, session, preset).await {
        Ok(first) => first,
        Err(close) => return close,
    };
    let tls = session.shared.tls.clone();
    if first == 0x16
        && preset.tls == TlsMode::Auto
        && let Some(config) = tls
    {
        return crate::tls::serve(stream, session, preset, config).await;
    }
    plain(stream, session, preset).await
}

/// Waits for the client's first byte (without reading it), sending the greeting when it is due:
/// at once for server-first protocols, or after `greet_after` of silence.
async fn first_byte(
    stream: &TcpStream,
    session: &mut Session<'_>,
    preset: &Preset,
) -> Result<u8, Close> {
    let mut greeting = preset.greeting.as_deref();
    let greet_at = session.started + preset.greet_after.std();
    let mut one = [0u8; 1];
    loop {
        if let Some(bytes) = greeting
            && tokio::time::Instant::now() >= greet_at
        {
            session.write_all(stream, bytes).await?;
            session.tx_len += bytes.len() as u64;
            session.greeted = true;
            greeting = None;
        }
        let (wake, reason) = session.next_deadline();
        let greeting_due = greeting.is_some();
        tokio::select! {
            biased;
            () = reached(session.shared.phase.clone(), Phase::Stop) => return Err(Close::Shutdown),
            () = sleep_until(wake) => return Err(reason),
            // The loop sends it.
            () = sleep_until(greet_at), if greeting_due => {}
            peeked = stream.peek(&mut one) => return match peeked {
                Ok(0) => Err(Close::PeerClosed),
                Ok(_) => Ok(one[0]),
                Err(e) => Err(error_close(&e)),
            },
        }
    }
}

/// Plain text: read, record, and answer by framing.
async fn plain(stream: &TcpStream, session: &mut Session<'_>, preset: &Preset) -> Close {
    let mut script = Script::new(preset);
    let mut buffer = [0u8; 4096];
    loop {
        let n = match session.read(stream, &mut buffer).await {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(close) => return close,
        };
        let data = buffer.get(..n).unwrap_or_default();
        if let Err(close) = session.received(data).await {
            return close;
        }
        let answer = script.received(data);
        for reply in &answer.replies {
            if let Err(close) = session.write_all(stream, reply).await {
                return close;
            }
            session.tx_len += reply.len() as u64;
        }
        session.replies = script.sent();
        if answer.close {
            return Close::Replied;
        }
    }
}

#[cfg(test)]
mod tests {
    use driveby_config::presets::built_in;

    use super::*;

    #[test]
    fn framing() {
        let mut http = Framer::new(Framing::HttpHead);
        assert_eq!(http.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r"), 0);
        assert_eq!(http.feed(b"\nGET /2 HTTP/1.1\r\n\r\n"), 2);
        assert_eq!(http.feed(b"\r\r\n\r\n"), 1);
        assert_eq!(http.feed(b"\n\n\r\n\n"), 0);
        let mut line = Framer::new(Framing::Line);
        assert_eq!(line.feed(b"root\r\nadmin\n12"), 2);
        let mut chunk = Framer::new(Framing::Chunk);
        assert_eq!((chunk.feed(b"x"), chunk.feed(b"")), (1, 0));
    }

    #[test]
    fn telnet_answers_by_line_and_repeats_its_last_reply() {
        let presets = built_in();
        let mut script = Script::new(&presets["telnet"]);
        assert_eq!(script.received(b"ro").replies, Vec::<&[u8]>::new());
        assert_eq!(script.received(b"ot\r\n").replies, [&b"Password: "[..]]);
        let failed = &b"\r\nLogin incorrect\r\n\r\nlogin: "[..];
        assert_eq!(
            script.received(b"w\r\nx\r\ny\r\nz\r\n").replies,
            [failed, failed, failed, failed]
        );
        // max_replies is 5.
        assert_eq!(script.received(b"again\r\n").replies, Vec::<&[u8]>::new());
        assert_eq!(script.sent(), 5);
    }

    #[test]
    fn http_answers_the_head_and_closes() {
        let presets = built_in();
        let mut script = Script::new(&presets["http"]);
        let answer =
            script.received(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\n\r\n");
        assert_eq!(answer.replies.len(), 1);
        assert!(answer.close);
        assert!(answer.replies[0].starts_with(b"HTTP/1.1 404 Not Found\r\n"));
    }

    #[test]
    fn presets_without_replies_stay_quiet() {
        let presets = built_in();
        let mut script = Script::new(&presets["ssh"]);
        assert_eq!(
            script.received(b"SSH-2.0-Go\r\n").replies,
            Vec::<&[u8]>::new()
        );
    }
}
