# 06 — The Listener (`driveby-listen`)

Decisions: D-008 (sensors only record), D-010 (response modes), D-023 (internals), D-027
(hardening), D-042 (default ports).

## 1. What it does, and nothing more
`driveby-listen` binds the configured TCP and UDP ports, accepts every connection and datagram,
records what arrives (spec 09 §2), optionally sends fixed bytes (§3), and closes. It doesn't parse
what it receives (TLS termination is done by `rustls`), doesn't resolve names, doesn't open outbound
connections, doesn't serve files, and doesn't compress or delete data. Its start-up sequence is
spec 17 §3: bind everything, drop privileges, sandbox, then start accepting.

## 2. Ports
- **TCP ports** from `[[listen.port]]` entries (spec 13 §3). Each binds on every configured address
  (default `0.0.0.0` and `::`, with `IPV6_V6ONLY` so both families are separate sockets). A port
  that can't be bound is a start-up error naming the port (another program has it), unless the entry
  says `optional = true`.
- **UDP ports** the same way. Each datagram is one `dgram` event. **UDP is never answered** (D-010):
  the UDP code has no call that sends. Each socket asks the kernel for every datagram's
  destination address (`IP_PKTINFO`, `IPV6_RECVPKTINFO`) and its true length (`MSG_TRUNC`), so a
  wildcard socket records where a datagram was sent while copying only `udp_keep` bytes.
- **The catch-all port** (bound only in `all-ports-and-capture`, spec 07 §3): one extra TCP port
  (default `65000`) where nftables sends every other port's connections; the listener reads
  `SO_ORIGINAL_DST` and records the original destination port. A connection made straight to the
  catch-all port (not redirected) has no different original destination and is recorded as port
  65000. Its response mode is `[listen.catch_all].response` (default `banner` with presets chosen by
  the original port, §4).
- Ports in `emulate` mode are skipped: `driveby-emulate` binds them (spec 08). `driveby config check`
  refuses a port claimed twice.
- **Backlog** is 4096 (or `somaxconn` if lower). SYN cookies are the kernel's job; spec 16 §4 lists
  the recommended `sysctl` settings.

## 3. Response modes (per port)
**`silent`.** Accept, read, record, close. Never writes a byte, not even a TLS alert. Still records
the TLS ClientHello when a client sends one, since that is just received bytes.

**`banner` (default, D-010).** Sends only fixed bytes from the port's preset (§4); nothing sent ever
depends on the *content* of what was received, only on its *timing and framing*:
1. **Greeting.** If the preset has a greeting, it is sent when the client has said nothing for
   `greet_after` (0 for protocols where the server always speaks first, such as SSH, FTP, SMTP,
   Telnet, VNC, MySQL; a few seconds for "generic" ports, to learn what the client sends unprompted).
   A client that speaks first gets no greeting. The listener looks at the first byte without
   reading it (`peek`), so the same bytes are then recorded either as TLS or as plain data.
2. **TLS.** If the first byte received is `0x16` (a TLS handshake record) and the preset's `tls` is
   `auto` (the default), the listener copies the raw bytes it receives during the handshake (up to
   `tls_hello_cap`) into the record, and completes the handshake with `rustls` using the instance's
   self-signed certificate (created by `driveby init`, spec 13 §2). It offers ALPN `http/1.1` only,
   accepts TLS 1.2 and 1.3, and records what `rustls` reports: the protocol version, the cipher
   suite, the ALPN chosen, and the SNI name sent. Everything after the handshake is recorded
   decrypted and handled by the preset as if it were plaintext. A failed handshake is recorded with
   its error class (`no_shared_cipher`, `bad_hello`, `peer_closed`, …) and `close = "tls"`; the
   alert `rustls` prepares is sent if the client still listens. A client offering only ALPN
   protocols other than `http/1.1` is refused as `no_shared_cipher`. Each TLS session counts 32 KiB
   against `buffered_bytes_total` for as long as it lasts, so thousands of half-open handshakes
   can't grow memory past it (D-057). The certificate and key are read at start, before the
   sandbox; a key readable by group or others, or a missing certificate when some banner port
   terminates TLS, is a configuration error (exit code 2).
3. **Replies.** The preset may have a list of fixed replies. Reply *n* is sent when the client
   completes its *n*-th message, where a message ends at the preset's framing: a line (`\n`), an
   HTTP head (`\r\n\r\n`), or any chunk of data (binary protocols). After the last reply, the last
   one repeats for each further message up to `max_replies` (default 5), then nothing more is sent.
4. The connection stays open, reading and recording, until the client closes, a limit is reached
   (§5), or the preset says `close_after_reply = true` (`close = "replied"`; the built-in `http`,
   `https`, and `mysql` presets do, as their replies say they will).

This "script of fixed bytes driven by framing" gets most of the value of emulation (a Telnet client
sends its username after `login:` and its password after `Password:`) without the listener ever
interpreting input.

**`emulate`.** The port belongs to `driveby-emulate` (spec 08, later phase); the listener ignores it.

## 4. Presets
A preset is a named, fixed response script. The built-in presets are below; `driveby init` assigns
them by port number (a port behind a router's forward by its public port, D-078), an unknown port
gets `generic`, and the owner may define or override presets in the configuration (bytes as UTF-8
text with `\r`, `\n`, `\xNN` escapes). A preset never contains anything taken from traffic.

| Preset | Default ports | Greeting | Framing | Replies |
|--------|---------------|----------|---------|---------|
| `http` | 80, 8080, 8000, 8888, 9200 | — | HTTP head | `HTTP/1.1 404 Not Found` with `Content-Length: 0` and `Connection: close` |
| `https` | 443, 8443 | — | HTTP head, inside TLS | as `http` |
| `ssh` | 22, 2222 (only if chosen, D-042) | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` | chunk | — (records the client's identification line and KEXINIT) |
| `telnet` | 23, 2323 | `\r\nlogin: ` | line | `Password: `, then `\r\nLogin incorrect\r\n\r\nlogin: ` |
| `ftp` | 21 | `220 (vsFTPd 3.0.5)` | line | `331 Please specify the password.`, then `530 Login incorrect.` |
| `smtp` | 25, 587 | `220 mail.example.net ESMTP Postfix` | line | `250 mail.example.net`, then `250 2.0.0 Ok` |
| `mysql` | 3306 | a fixed MySQL 8 handshake packet | chunk | a fixed "access denied" error packet |
| `redis` | 6379 | — | line | `-NOAUTH Authentication required.` |
| `vnc` | 5900 | `RFB 003.008\n` | chunk | — |
| `rdp`, `smb`, `mssql`, `postgres` | 3389, 445, 1433, 5432 | — | chunk | — (the client speaks first; what it sends is the data) |
| `generic` | any other | — (waits 5 s) | chunk | — |

The banner strings imitate common real servers so that scanners proceed. They are configuration,
not code, and the owner can change them; spec 17 §6 explains why imitating a version is acceptable
here.

## 5. Limits
Every quantity an attacker can make bigger has a limit (D-023). When a limit is reached the
listener closes, drops, or truncates, and **counts**; it never blocks, waits for memory, or crashes.

| Setting | Default | When exceeded |
|---------|---------|---------------|
| `max_connections` | 4096 | New connections are accepted and closed at once (draining the backlog) and counted per source. |
| `max_connections_per_source` | 32 | Same, for that source address (IPv6 sources are grouped by /64). |
| `accept_rate_per_source`, `accept_burst_per_source` | 10/s, burst 50 | Same. |
| `rx_cap` (bytes kept per connection) | 64 KiB | Further bytes are read and counted (`rx_len`), not stored (`rx_truncated = true`). |
| `rx_max` (bytes read per connection) | 4 MiB | Closed (`close = "rx_cap"`), so one client can't keep the listener reading forever. |
| `tls_hello_cap` | 16 KiB | The handshake is abandoned (`tls_error = "hello_too_large"`). |
| `idle_timeout` | 15 s | Closed (`close = "idle"`). |
| `total_timeout` | 60 s | Closed (`close = "total"`). |
| `buffered_bytes_total` | 64 MiB | New reads wait for buffer space up to 1 s, then the connection is closed (`close = "memory"`). |
| `record_queue` | 50,000 events | The event is dropped and counted (`dropped_queue`). |
| `chunk_timeline` | 64 entries | Further chunk timings are not kept (the byte count still is). |
| `udp_keep` (bytes kept per datagram) | 2 KiB | Truncated and flagged. |
| `udp_rate_per_source`, `udp_burst_per_source` | 50/s, burst 200 | Dropped and counted per source. |
| `tracked_sources` | 100,000 | The least recently seen source's counters are forgotten. |
| `min_free_disk` (in `[storage]`, shared with the capture) | 1 GiB (or a percentage) | Events are written without payload bytes (`rx_omitted = "disk"`) until space returns. |

Counted drops are reported in a `limits` event per source per minute (not one event per drop, so a
flood can't multiply writes) and in the per-minute `stats` event (spec 09 §2).

`buffered_bytes_total` covers every payload byte the listener holds: a connection's kept bytes
and handshake bytes are reserved before they are stored and released only after the writer has
written the event, so the queue can't grow memory past it either. A datagram whose bytes can't be
reserved at once is dropped and counted (`dropped_queue`). `tracked_sources` must be at least
`max_connections`; a source with an open connection is never forgotten, and when the table is full
the least recently seen tenth of the idle sources are. Accept errors (such as running out of
descriptors) are counted and the accept loop pauses 50 ms (D-056).

## 6. What is recorded
For each TCP connection, one `conn` event written when it ends (spec 09 §2 has the exact fields):
a random 128-bit id; start and end times (microseconds, UTC); source and destination address and
port (and the original destination port behind the redirect); the response mode and preset; the TLS
details and raw handshake bytes, if any; the received bytes (up to `rx_cap`, base64) with the true
total; the timing of each received chunk (offset and length, up to `chunk_timeline`); the bytes sent
(total, and which replies); and how it ended (`peer_closed`, `peer_reset`, `idle`, `total`,
`rx_cap`, `memory`, `shutdown`, `error`). For each UDP datagram, one `dgram` event with times,
addresses, ports, and the bytes (up to `udp_keep`).

A connection that is open when its segment closes is written to the segment in which it **ends**,
with its true start time; the reporter counts it in the period where it started (spec 09 §4).

The listener also writes `sensor` events (start with version, configuration hash, ports and modes;
stop), a `stats` event every minute (connections open, accepted, closed by reason, bytes, drops,
queue depth, memory in use), and `limits` events (§5).

## 7. Operation
- **Signals:** `SIGTERM`/`SIGINT` stop accepting (and stop reading UDP), give open connections up to
  5 s, record the rest
  with `close = "shutdown"`, close and rename the current segment, and exit 0. There is no reload:
  a configuration change means a restart (rebinding needs the privileges that were dropped).
- **Clock:** segment boundaries follow the wall clock (UTC). If the clock jumps backwards, the
  listener keeps writing to the current segment until the wall clock passes its end; a forward jump
  closes it at once. Both are logged.
- **Its own log** (standard error, collected by journald or the container runtime) holds start-up,
  shutdown, configuration summary, errors, and one line of counts per minute. It **never contains
  traffic data** (no addresses, no bytes), so nothing an attacker sends can inject into the system
  log; addresses and bytes live only in the segment files.
- **Exit codes:** 0 normal stop; 2 configuration error; 3 bind failure; 4 hardening failure; 1 any
  other fatal error. systemd restarts it on failure (spec 16 §2).
