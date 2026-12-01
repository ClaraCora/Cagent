//! monitor-agent: reports one Linux host to a monitor hub over WebSocket.

mod collect;
mod credentials;
mod probe_policy;
mod report;
mod terminal;

use probe_policy::Probes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

// Shares the clock `tokio::time::timeout` and `sleep` read, so deadline
// arithmetic cannot drift from the timers enforcing it, and tests can advance
// it. Outside a paused runtime this is the monotonic clock.
use tokio::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::{Sink, SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use collect::Collector;

struct Args {
    server: String,
    token: String,
    interval: u64,
    /// Permits plain HTTP to a hub reached at ip:port with no TLS in front.
    /// Off by default: the token would otherwise travel in the clear.
    insecure: bool,
    disable_terminal: bool,
}

fn usage() -> ! {
    eprintln!(
        "monitor-agent {}\n\n\
         Usage: monitor-agent --server <url> [--token-file <path>] [options]\n\n\
         Options:\n  \
           --server <url>       Hub base URL, e.g. https://hub.example.com\n  \
           --token-file <path>  Read the node token from a private file\n  \
           --token <token>      Legacy argument, visible in process listings\n  \
           --interval <secs>    Report interval (default 1)\n  \
           --insecure           Allow plain ws:// to a remote hub; the token\n  \
                                travels in the clear. Only for a hub reached\n  \
                                at ip:port with no TLS in front.\n",
        env!("CARGO_PKG_VERSION")
    );
    eprintln!("  --disable-terminal   Disable root terminal locally\n  --net-include <list>  Count only named interfaces (comma separated, suffix *)\n  --net-exclude <list>  Exclude named interfaces; takes precedence");
    std::process::exit(2)
}

fn parse_args() -> Result<Args> {
    let (mut server, mut token, mut interval, mut insecure) = (None, None, 1u64, false);
    let mut token_file = None;
    let mut disable_terminal =
        credentials::terminal_disabled(std::env::var_os("MONITOR_DISABLE_TERMINAL").as_deref());
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || it.next().unwrap_or_else(|| usage());
        match arg.as_str() {
            "--server" => server = Some(value()),
            "--token" => token = Some(value()),
            "--token-file" => token_file = Some(value()),
            "--interval" => interval = value().parse().unwrap_or_else(|_| usage()),
            "--insecure" => insecure = true,
            "--disable-terminal" => disable_terminal = true,
            "--net-include" => std::env::set_var("MONITOR_NET_INCLUDE", value()),
            "--net-exclude" => std::env::set_var("MONITOR_NET_EXCLUDE", value()),
            "-h" | "--help" => usage(),
            other => bail!("unknown argument: {other}"),
        }
    }
    let server = server.or_else(|| std::env::var("MONITOR_SERVER").ok()).unwrap_or_else(|| usage());
    let token = match (token_file, token) {
        (Some(_), Some(_)) => bail!("choose exactly one of --token-file and --token"),
        (Some(file), None) => credentials::read_token(std::path::Path::new(&file))?,
        (None, Some(token)) => token,
        (None, None) => std::env::var("MONITOR_TOKEN").unwrap_or_else(|_| usage()),
    };
    Ok(Args { server, token, interval: interval.clamp(1, 3600), insecure, disable_terminal })
}

/// `https://host/path` -> `wss://host/path/api/agent/ws`. The token travels in
/// an Authorization header rather than the query string, keeping it out of
/// reverse-proxy access logs.
///
/// `insecure` declares that the hub has no TLS. It permits plain ws:// to a
/// remote hub and suppresses the bare-host upgrade to TLS; without the latter
/// the flag would dial a port that cannot complete a TLS handshake.
fn ws_url(server: &str, insecure: bool) -> Result<String> {
    let base = server.trim_end_matches('/');
    let scheme = if insecure { "ws" } else { "wss" };
    let base = match base.split_once("://") {
        Some(("https", rest)) => format!("wss://{rest}"),
        Some(("http", rest)) => format!("ws://{rest}"),
        Some(("wss" | "ws", _)) => base.to_owned(),
        _ => format!("{scheme}://{base}"),
    };
    // RFC 3986 places userinfo before the host, so `127.0.0.1:28080@evil.example.com`
    // reads as loopback to any check that splits at the first colon while the
    // connection goes to the name following it -- bypassing both the refusal below
    // and `--insecure`. A hub address never needs userinfo, so it is rejected.
    let authority = base.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    if authority.contains('@') {
        bail!("server URL must not contain '@': the host is whatever follows it, not what precedes it");
    }
    if base.starts_with("ws://") && !insecure && !is_loopback(&base) {
        bail!(
            "refusing plaintext ws:// to a remote hub; the token would travel in the clear. \
             Pass --insecure if that hub really has no TLS"
        );
    }
    Ok(format!("{base}/api/agent/ws"))
}

/// Parses the host rather than prefix-matching it: `127.attacker.example`
/// begins with the loopback net but resolves elsewhere. IPv6 literals are
/// bracketed, so the port is not split off at the first colon. Anything that is
/// not a literal loopback address falls to the plaintext refusal, including
/// `::ffff:127.0.0.1`.
///
/// `ws_url` has already rejected an authority containing `@`, so the first
/// colon here is the port separator.
fn is_loopback(url: &str) -> bool {
    let authority = url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    host.parse::<std::net::IpAddr>().map_or(host == "localhost", |ip| ip.is_loopback())
}

#[derive(Deserialize)]
struct Rpc {
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Deserialize, Clone, Debug)]
struct PingTask {
    id: i64,
    target: String,
    interval: u64,
}

#[derive(Serialize)]
struct Notification<'a, T> {
    jsonrpc: &'static str,
    method: &'a str,
    params: T,
}

fn notify(method: &str, params: impl Serialize) -> serde_json::Result<Message> {
    // Write the metric struct straight to the socket payload. Going through Value
    // allocates an object for every sample and widens f32 numbers before printing.
    let text = serde_json::to_string(&Notification { jsonrpc: "2.0", method, params })?;
    Ok(Message::Text(text.into()))
}

/// Writes under a deadline drawn from the remaining silence budget.
///
/// Reads and writes share one `select!` loop, so a socket that never drains
/// also stalls the watchdog; the kernel abandons such a socket only after
/// tcp_retries2, roughly fifteen minutes.
///
/// Charging the write against the remaining budget rather than a fresh
/// [`HUB_SILENCE`] bounds a stall at the end of a quiet stretch: two full
/// budgets would exceed the 120s after which the hub drops the node. An
/// exhausted budget fails the write and ends the session, as the watchdog
/// would have.
///
/// A timed-out write leaves a partial frame in the stream; every caller ends
/// the session on the error, discarding it with the socket.
async fn send(
    ws: &mut (impl Sink<Message, Error = WsError> + Unpin),
    m: Message,
    budget: Duration,
) -> Result<()> {
    tokio::time::timeout(budget, ws.send(m))
        .await
        .map_err(|_| anyhow!("write stalled for {}s", budget.as_secs()))?
        .context("write")
}

/// Remaining silence budget, measured from the last sign of life.
///
/// Every write draws from this single window, so no sequence of writes can
/// push the give-up point beyond one [`HUB_SILENCE`] past the last frame.
fn remaining(last_frame: Instant) -> Duration {
    HUB_SILENCE.saturating_sub(last_frame.elapsed())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = parse_args()?;
    let url = ws_url(&args.server, args.insecure)?;
    // systemd provides the token through EnvironmentFile. Do not let a shell
    // opened later by the terminal expose that credential through `env` or
    // `/proc/<pid>/environ`.
    std::env::remove_var("MONITOR_TOKEN");
    std::env::remove_var("MONITOR_SERVER");
    // Reported once at startup. install.sh hardens this unit with
    // ProtectHome=yes, which mounts a tmpfs over /home; where /home is its own
    // filesystem the totals then omit it. The unit file owns that decision, but
    // the discrepancy must not go unreported.
    for mount in collect::shadowed_mounts(&std::fs::read_to_string("/proc/self/mounts").unwrap_or_default()) {
        eprintln!("{mount} is covered by another mount and is not counted toward disk totals");
    }
    let probes = Arc::new(Probes::new(
        terminal_transport(&url),
        &std::env::var("MONITOR_HTTP_PROBE_ALLOWLIST").unwrap_or_default(),
    ));
    let mut collector = Collector::new();
    let mut wait = 0u64;

    loop {
        // Set by `session` once the handshake completes, so a connect that
        // never finished cannot pass its CONNECT_DEADLINE off as a session
        // that ran. `None` means never connected, which keeps the backoff
        // doubling.
        let mut connected = None;
        if let Err(e) = session(&url, &args, &mut collector, &probes, &mut connected).await {
            eprintln!("session ended: {e:#}");
        }
        wait = reconnect_wait(wait, connected.map_or(Duration::ZERO, |t: Instant| t.elapsed()));
        let entropy = std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), wait);
        tokio::time::sleep(retry_delay(wait, entropy)).await;
    }
}

/// Backoff before the next connection attempt, derived from the previous wait
/// and the duration of the session that just ended -- measured from the
/// handshake, so a peer that swallows a connect for the whole
/// [`CONNECT_DEADLINE`] earns no credit.
///
/// A session that reported for a while proves the hub reachable and the token
/// valid, so the wait resets to one second. Only short-lived sessions keep
/// doubling, which keeps an agent off a hub in a crash loop.
fn reconnect_wait(previous: u64, lasted: Duration) -> u64 {
    if lasted >= Duration::from_secs(30) {
        1
    } else {
        (previous * 2).clamp(1, 60)
    }
}

fn retry_delay(base: u64, entropy: u64) -> Duration {
    if base <= 1 {
        return Duration::from_secs(1);
    }
    let ceiling = base * 1000;
    Duration::from_millis(ceiling - ceiling / 4 + entropy % (ceiling / 4 + 1))
}

/// Deadline covering all three stages of establishing a connection.
///
/// Only the TCP handshake has a deadline of its own; the TLS exchange and the
/// HTTP upgrade have none, so a peer that accepts and then goes silent would
/// leave `connect_async` pending indefinitely, and the agent running without
/// reporting or logging.
///
/// Deliberately generous: a healthy connect takes a quarter of a second, the
/// slowest measured sixty. This is not a latency budget but the point past
/// which nothing is expected to arrive.
const CONNECT_DEADLINE: Duration = Duration::from_secs(120);
const ADDRESS_FALLBACK: Duration = Duration::from_secs(5);

/// Keep the resolver's first choice, then give the other family a turn even
/// if a DNS response starts with several addresses on the same broken route.
async fn dial_addresses<T, F: std::future::Future<Output = std::io::Result<T>>>(
    mut addresses: Vec<SocketAddr>,
    mut dial: impl FnMut(SocketAddr) -> F,
) -> Result<T> {
    let Some(first) = addresses.first() else { bail!("hub has no addresses") };
    if let Some(index) = addresses.iter().position(|a| a.is_ipv4() != first.is_ipv4()) {
        addresses[1..=index].rotate_right(1);
    }
    let mut addresses = addresses.into_iter().peekable();
    let mut last_error = None;
    while let Some(address) = addresses.next() {
        let attempt = dial(address);
        let result = if addresses.peek().is_some() {
            tokio::time::timeout(ADDRESS_FALLBACK, attempt)
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
        } else {
            // DNS, this last attempt, TLS and HTTP share CONNECT_DEADLINE.
            attempt.await
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = Some((address, error)),
        }
    }
    let (address, error) = last_error.expect("nonempty address list");
    Err(error).with_context(|| format!("connecting to {address}"))
}

/// Bound incoming probe lists and terminal commands independently of the
/// working buffer. Larger permitted frames are read in chunks.
const MAX_MESSAGE: usize = 64 * 1024;

fn socket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(8 * 1024)
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
}

/// How long the agent waits for any frame from the hub before giving up.
///
/// The hub pings every 30 seconds and drops an agent silent for 120. Without a
/// matching watchdog, a one-way path failure -- an expired NAT entry, a route
/// gone dark -- leaves the agent writing into a socket the kernel retransmits
/// on for fifteen minutes, long after the panel has marked the node offline.
///
/// Staying under the hub's own timeout makes the agent give up first, bounding
/// recovery at this constant rather than at tcp_retries2.
const HUB_SILENCE: Duration = Duration::from_secs(90);

fn terminal_transport(url: &str) -> bool {
    url.starts_with("wss://")
}

/// One connection: handshake, then report until the socket closes.
async fn session(
    url: &str,
    args: &Args,
    collector: &mut Collector,
    probes: &Arc<Probes>,
    connected: &mut Option<Instant>,
) -> Result<()> {
    let Args { token, interval, disable_terminal, .. } = args;
    let terminal_enabled = !disable_terminal;
    let mut request = url.into_client_request()?;
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().context("token is not header-safe")?);
    request.headers_mut().insert(report::HEADER, report::CODEC.parse()?);
    let config = socket_config();
    let connect = async {
        let uri = request.uri();
        let host = uri.host().context("missing hub host")?.trim_start_matches('[').trim_end_matches(']');
        let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("wss") { 443 } else { 80 });
        let addresses = tokio::net::lookup_host((host, port)).await.context("resolve hub")?.collect();
        let stream = dial_addresses(addresses, TcpStream::connect).await?;
        // Use the original request for TLS SNI, certificate verification,
        // WebSocket Host, authorization and codec negotiation.
        tokio_tungstenite::client_async_tls_with_config(request, stream, Some(config), None)
            .await
            .context("hub handshake")
    };
    let (mut ws, response) = tokio::time::timeout(CONNECT_DEADLINE, connect)
        .await
        .with_context(|| format!("no connection after {}s", CONNECT_DEADLINE.as_secs()))?
        .context("connect")?;
    let mut encoder = (response.headers().get(report::HEADER).is_some_and(|v| v == report::CODEC))
        .then(report::Encoder::default);
    eprintln!("connected");
    *connected = Some(Instant::now());
    // The clock starts at the handshake and the hello below draws from it like
    // every other write, so no two writes can each claim a full HUB_SILENCE.
    let mut last_frame = Instant::now();

    let mut facts = serde_json::to_value(collector.facts())?;
    let secure_transport = terminal_transport(url);
    facts["terminal_enabled"] = serde_json::json!(terminal_enabled && secure_transport);
    facts["terminal_reason"] = serde_json::json!(if !terminal_enabled {
        "policy"
    } else if !secure_transport {
        "plaintext"
    } else {
        "available"
    });
    facts["report_interval"] = serde_json::json!(interval);
    facts["network_interfaces"] = serde_json::json!(collect::active_interfaces());
    send(&mut ws, notify("hello", facts)?, remaining(last_frame)).await?;

    let (result_tx, mut result_rx) = mpsc::channel::<Message>(64);
    let mut ping_tasks: Vec<(PingTask, tokio::task::JoinHandle<()>)> = Vec::new();
    let mut terminals = terminal::Manager::default();
    let mut ticker = tokio::time::interval(Duration::from_secs(*interval));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let result = loop {
        tokio::select! {
            _ = ticker.tick() => {
                let sample = collector.collect();
                let encoded = match &mut encoder {
                    Some(encoder) => encoder.encode(sample),
                    None => notify("report", sample),
                };
                let message = match encoded {
                    Ok(message) => message,
                    Err(error) => break Err(error.into()),
                };
                if let Err(e) = send(&mut ws, message, remaining(last_frame)).await { break Err(e); }
            }
            // Rebuilt each pass from the last frame, so silence costs exactly
            // HUB_SILENCE rather than a polling interval more. Kept separate
            // from the report tick, which --interval can stretch to an hour.
            _ = tokio::time::sleep(remaining(last_frame)) => {
                break Err(anyhow!("no frame from the hub in {}s", HUB_SILENCE.as_secs()));
            }
            Some(msg) = result_rx.recv() => {
                if let Err(e) = send(&mut ws, msg, remaining(last_frame)).await { break Err(e); }
            }
            incoming = ws.next() => {
                // Any frame proves the path alive, including the hub's
                // heartbeat ping -- the only one on an otherwise idle link.
                last_frame = Instant::now();
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(rpc) = serde_json::from_str::<Rpc>(&text) {
                            if rpc.method == "ping.tasks" {
                                if let Ok(tasks) = serde_json::from_value::<Vec<PingTask>>(rpc.params) {
                                    respawn_ping_tasks(&mut ping_tasks, tasks, &result_tx, probes);
                                }
                            } else if rpc.method == "terminal.open" && !terminal_enabled {
                                let id = rpc.params.get("terminal_id").cloned().unwrap_or_default();
                                let params = serde_json::json!({"terminal_id": id, "message": "Agent 已在本机禁用 Web Terminal"});
                                if let Ok(msg) = notify("terminal.error", params) {
                                    let _ = result_tx.try_send(msg);
                                }
                            } else if rpc.method.starts_with("terminal.") {
                                terminals.handle(&rpc.method, rpc.params, &result_tx, secure_transport).await;
                            }
                        }
                    }
                    // Ping included: tungstenite queues the pong itself and
                    // sends it on the next read; a manual reply would duplicate it.
                    Some(Ok(_)) => {}
                    Some(Err(e)) => break Err(e.into()),
                    None => break Ok(()),
                }
            }
        }
    };

    for (_, handle) in ping_tasks {
        handle.abort();
    }
    terminals.close_all();
    result
}

/// Ceiling on concurrent probe loops.
///
/// A task serialises to about forty bytes, so one [`MAX_MESSAGE`] frame could
/// request some fifteen hundred; at the five-second interval floor that is
/// hundreds of outbound connects per second to hub-chosen addresses, which on
/// a shared VPS reads as a port scan and acts as an amplifier. A compromised
/// or merely buggy hub is within the threat model, so the list is bounded
/// rather than trusted.
const MAX_PING_TASKS: usize = 64;

/// Replaces the running probe loops with the hub's current task list, leaving
/// unchanged tasks in place so their timers survive a push.
fn respawn_ping_tasks(
    running: &mut Vec<(PingTask, tokio::task::JoinHandle<()>)>,
    mut wanted: Vec<PingTask>,
    tx: &mpsc::Sender<Message>,
    probes: &Arc<Probes>,
) {
    wanted.retain(|task| probes.allowed(&task.target));
    if wanted.len() > MAX_PING_TASKS {
        // Silent truncation would leave no record of which probes run.
        eprintln!("hub asked for {} ping tasks, running {MAX_PING_TASKS}", wanted.len());
        wanted.truncate(MAX_PING_TASKS);
    }
    running.retain(|(task, handle)| {
        let keep =
            wanted.iter().any(|w| w.id == task.id && w.target == task.target && w.interval == task.interval);
        if !keep {
            handle.abort();
        }
        keep
    });
    for task in wanted {
        if running.iter().any(|(t, _)| t.id == task.id) {
            continue;
        }
        let (tx, spawned) = (tx.clone(), task.clone());
        let probes = Arc::clone(probes);
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(spawned.interval.clamp(5, 3600)));
            // As with the report ticker, missed ticks must not fire back to
            // back: the default burst behaviour would turn one stalled
            // resolution into a rapid series of connects.
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                probes.pace().await;
                let latency = tcp_ping(&spawned.target, &probes).await;
                let reason = match latency {
                    -2 => Some("dns_timeout"),
                    -3 => Some("dns_error"),
                    -1 => Some("tcp_timeout"),
                    _ => None,
                };
                let msg = notify(
                    "ping.result",
                    serde_json::json!({
                        "task_id": spawned.id, "latency_ms": latency, "reason": reason
                    }),
                );
                let Ok(msg) = msg else { continue };
                if tx.send(msg).await.is_err() {
                    return;
                }
            }
        });
        running.push((task, handle));
    }
}

/// Deadline for one handshake, deliberately under the kernel's first SYN
/// retransmit.
///
/// Linux arms its initial SYN timer at one second. A longer wait turns a
/// dropped SYN into a late success, reporting the retransmit timer plus the
/// round trip as latency.
///
/// Cutting it short guarantees that every reading belongs to a handshake
/// completed on the first SYN, and that a dropped one becomes -1. The cost is
/// that a link whose genuine round trip exceeds this reads as unreachable.
const HANDSHAKE_DEADLINE: Duration = Duration::from_millis(900);

/// How many of a name's addresses one probe attempts.
///
/// Each dead address costs a [`HANDSHAKE_DEADLINE`], and a probe must not
/// outlast the five-second floor on its own interval.
const MAX_PING_ADDRS: usize = 3;

/// TCP handshake latency; -1 means connection failure, -2 DNS deadline,
/// and -3 DNS error. DNS errors are observations, never packet-loss samples.
async fn tcp_ping(target: &str, probes: &Probes) -> i32 {
    ping_with_lookup(probes.resolve(target)).await
}
async fn ping_with_lookup<I: Iterator<Item = std::net::SocketAddr>>(
    lookup: impl std::future::Future<Output = std::io::Result<I>>,
) -> i32 {
    // Bounded by the handshake deadline: a resolution slower than a connect is
    // useless as a latency sample, and `lookup_host` has no deadline of its own
    // -- glibc against a black-holed nameserver takes tens of seconds.
    //
    // This does not cancel the underlying `getaddrinfo`, which runs to
    // completion on a blocking thread; it only keeps this probe on cadence.
    let Ok(resolved) = tokio::time::timeout(HANDSHAKE_DEADLINE, lookup).await else {
        return -2;
    };
    // Resolver failures have their own status and are excluded from link loss.
    let Ok(addresses) = resolved else { return -3 };
    handshake(addresses).await
}

/// Round-trip time of the first address that completes a handshake.
///
/// The clock restarts on each address, so a dead one contributes nothing;
/// summing them would report the accumulated wait as latency.
///
/// Every failure advances to the next address, refusals included. glibc
/// returns the v6 address first, and on a host whose v6 has no route stopping
/// there would permanently report a target reachable over v4 as down.
async fn handshake(addresses: impl Iterator<Item = std::net::SocketAddr>) -> i32 {
    for address in addresses.take(MAX_PING_ADDRS) {
        let started = std::time::Instant::now();
        if let Ok(Ok(_)) = tokio::time::timeout(HANDSHAKE_DEADLINE, TcpStream::connect(address)).await {
            return started.elapsed().as_millis().min(i32::MAX as u128) as i32;
        }
    }
    -1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_silent_first_family_leaves_time_for_the_other_family() {
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let other_v6 = "[2001:db8::2]:443".parse().unwrap();
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let mut tried = Vec::new();
        let start = Instant::now();
        let answer = dial_addresses(vec![v6, other_v6, v4], |addr| {
            tried.push(addr);
            async move {
                if addr.is_ipv6() {
                    std::future::pending::<()>().await;
                }
                Ok(addr)
            }
        })
        .await
        .unwrap();
        assert_eq!(answer, v4);
        assert_eq!(tried, [v6, v4]);
        assert_eq!(start.elapsed(), ADDRESS_FALLBACK);
    }

    #[tokio::test(start_paused = true)]
    async fn a_single_slow_address_can_use_the_whole_connection_budget() {
        let address = "192.0.2.1:80".parse().unwrap();
        let dial = dial_addresses(vec![address], |addr| async move {
            tokio::time::sleep(ADDRESS_FALLBACK * 2).await;
            Ok(addr)
        });
        assert_eq!(tokio::time::timeout(CONNECT_DEADLINE, dial).await.unwrap().unwrap(), address);
    }

    #[test]
    fn compact_reports_round_trip_all_fields_and_exact_byte_counters() {
        for cpu in [0.0, 17.1, 99.987_65] {
            let metrics = collect::Metrics {
                boot_id: "test-boot".into(),
                cpu,
                load: [0.03, 1.12, 13.37],
                net_rx_total: Some((1 << 53) + 1),
                net_tx_total: Some(i64::MAX as u64 - 1),
                ..Default::default()
            };
            let old = serde_json::json!({"jsonrpc":"2.0","method":"report","params":metrics});
            let msg = notify("report", &metrics).unwrap();
            let text = msg.to_text().unwrap();
            let mut decoded: serde_json::Value = serde_json::from_str(text).unwrap();
            // The shorter spelling must recover the identical measured f32. All
            // other fields, including integer zeros and counters, must match exactly.
            assert_eq!(decoded["params"]["cpu"].as_f64().unwrap() as f32, cpu);
            for (item, expected) in decoded["params"]["load"].as_array().unwrap().iter().zip(metrics.load) {
                assert_eq!(item.as_f64().unwrap() as f32, expected);
            }
            assert_eq!(decoded["params"]["load"].as_array().unwrap().len(), 3);
            for key in ["cpu", "load"] {
                decoded["params"][key] = old["params"][key].clone();
            }
            assert_eq!(decoded, old);
            assert!(text.len() < old.to_string().len());
        }
    }

    #[tokio::test]
    async fn small_read_buffer_delivers_large_commands_and_keeps_the_message_limit() {
        use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};
        let (left, right) = tokio::io::duplex(2 * MAX_MESSAGE);
        let mut client = WebSocketStream::from_raw_socket(left, Role::Client, Some(socket_config())).await;
        let mut server = WebSocketStream::from_raw_socket(right, Role::Server, None).await;
        let payload = "x".repeat(MAX_MESSAGE);
        server.send(Message::text(payload.clone())).await.unwrap();
        assert_eq!(client.next().await.unwrap().unwrap().to_text().unwrap(), payload);
        server.send(Message::text(payload + "x")).await.unwrap();
        assert!(matches!(client.next().await, Some(Err(WsError::Capacity(_)))));
    }

    #[test]
    fn plaintext_loopback_may_report_but_never_opens_a_terminal() {
        let local = ws_url("http://127.0.0.1:28080", false).unwrap();
        assert!(!terminal_transport(&local));
        assert!(terminal_transport(&ws_url("https://hub.example", false).unwrap()));
    }

    #[test]
    fn a_hub_restart_costs_a_second_while_an_unreachable_one_still_backs_off() {
        // Nothing on the other end: double to the ceiling and hold. Zero is
        // what the caller passes for a connect that never completed, so a
        // stalled attempt cannot be credited as a session that ran.
        let mut wait = 0;
        let climb: Vec<u64> = (0..8)
            .map(|_| {
                wait = reconnect_wait(wait, Duration::ZERO);
                wait
            })
            .collect();
        assert_eq!(climb, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(retry_delay(1, 123), Duration::from_secs(1));
        assert_ne!(retry_delay(60, 10), retry_delay(60, 20));
        assert!(retry_delay(60, u64::MAX) <= Duration::from_secs(60));

        // A session that ran resets the wait however high it had climbed:
        // the hub-restart case.
        assert_eq!(reconnect_wait(60, Duration::from_secs(3600)), 1);
        // Connected but dropped too early to prove anything: still a retreat.
        assert_eq!(reconnect_wait(4, Duration::from_secs(29)), 8);
    }

    #[test]
    fn ws_url_upgrades_scheme_and_refuses_plaintext_to_remote() {
        assert_eq!(ws_url("https://hub.example.com/", false).unwrap(), "wss://hub.example.com/api/agent/ws");
        assert_eq!(ws_url("http://127.0.0.1:28080", false).unwrap(), "ws://127.0.0.1:28080/api/agent/ws");
        // A bare host defaults to TLS rather than leaking the token.
        assert!(ws_url("hub.example.com", false).unwrap().starts_with("wss://"));
        assert!(ws_url("http://hub.example.com", false).is_err());
        // Bracketed IPv6 loopback is not remote.
        assert_eq!(ws_url("http://[::1]:28080", false).unwrap(), "ws://[::1]:28080/api/agent/ws");
        assert_eq!(ws_url("http://localhost:28080", false).unwrap(), "ws://localhost:28080/api/agent/ws");
        // A name that merely begins like the loopback net belongs to someone
        // else: the host is parsed, not prefix-matched.
        assert!(ws_url("http://127.attacker.example/", false).is_err());
        // Fail closed: a mapped literal is not read as loopback either.
        assert!(ws_url("http://[::ffff:127.0.0.1]:28080", false).is_err());
        // Userinfo places a loopback address where the host check looks and
        // another name where the socket goes; http::Uri resolves this authority's
        // host to evil.example.com. --insecure skips the plaintext refusal, so the
        // check cannot live inside it.
        assert!(ws_url("http://127.0.0.1:28080@evil.example.com/", false).is_err());
        assert!(ws_url("http://127.0.0.1:28080@evil.example.com/", true).is_err());
        assert!(ws_url("https://hub.example.com@evil.example.com/", false).is_err());
        // No token anywhere in the URL; it travels in a header.
        assert!(!ws_url("https://hub.example.com", false).unwrap().contains("token"));
    }

    /// `--insecure` covers a hub reached at ip:port with no TLS: it permits the
    /// plaintext hop and suppresses the bare-host TLS upgrade, which would
    /// otherwise dial wss:// at a port that cannot answer.
    #[test]
    fn insecure_allows_plaintext_to_a_remote_hub_and_stops_upgrading_bare_hosts() {
        assert_eq!(
            ws_url("http://203.0.113.10:28080", true).unwrap(),
            "ws://203.0.113.10:28080/api/agent/ws"
        );
        assert_eq!(ws_url("203.0.113.10:28080", true).unwrap(), "ws://203.0.113.10:28080/api/agent/ws");
        // An explicit https:// hub stays on TLS: the flag permits plaintext
        // rather than forcing it.
        assert_eq!(ws_url("https://hub.example.com", true).unwrap(), "wss://hub.example.com/api/agent/ws");
    }

    #[tokio::test]
    async fn tcp_ping_measures_success_and_reports_failure() {
        let probes = Probes::new(true, "");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { while listener.accept().await.is_ok() {} });
        // A loopback handshake completes within a millisecond, so this reads 0
        // either way; what it pins is the contract that reachable is
        // non-negative and unreachable is -1.
        assert!(tcp_ping(&addr.to_string(), &probes).await >= 0);
        assert_eq!(tcp_ping("127.0.0.1:1", &probes).await, -1, "nothing is listening there");
        // A failed resolution is an unreachable target, not a missing sample.
        // std rejects this port before the resolver is reached, so the
        // assertion needs no network.
        assert_eq!(tcp_ping("127.0.0.1:99999", &probes).await, -3, "an unresolvable target is unreachable");

        // First address dead: a dual-stack target on a host whose v6 goes
        // nowhere. The probe advances rather than reporting it unreachable.
        let dead: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(handshake([dead, addr].into_iter()).await >= 0, "a dead address must not end the probe");
        assert_eq!(handshake([dead, dead].into_iter()).await, -1, "every address failed");
        // Past the ceiling the remainder are skipped; a long address list
        // would otherwise hold a probe past its own interval.
        assert_eq!(
            handshake([dead, dead, dead, addr].into_iter()).await,
            -1,
            "a fourth address is not tried"
        );
    }

    /// The deadline must stay under the kernel's first SYN retransmit, or a
    /// dropped SYN returns as roughly 1200ms of apparent latency -- the 1s timer
    /// plus the round trip. Such readings cluster at 1200ms and 3200ms, the
    /// signature of a retransmit rather than a slow link.
    #[test]
    fn the_handshake_deadline_stays_under_the_kernels_syn_timer() {
        assert!(
            HANDSHAKE_DEADLINE < Duration::from_secs(1),
            "a deadline at or past the 1s initial RTO lets retransmits be reported as latency"
        );
    }

    /// The hub pings every 30s and drops an agent silent for 120s. Both ends of
    /// this window are load-bearing and neither is visible from this file.
    ///
    /// The bound holds only because the watchdog sleeps to a deadline and each
    /// write draws from what remains of that same deadline; the two structures
    /// enforcing that are asserted separately below.
    #[test]
    fn the_agent_gives_up_on_a_silent_hub_before_the_hub_gives_up_on_it() {
        assert!(
            HUB_SILENCE < Duration::from_secs(120),
            "past the hub's own timeout the agent stops being what recovers the connection"
        );
        assert!(HUB_SILENCE > Duration::from_secs(60), "two lost heartbeats are a blip, not a dead link");
    }

    /// A sink that never accepts: the socket whose peer has stopped reading,
    /// which is the case the write deadline exists for.
    struct NeverDrains;

    impl Sink<Message> for NeverDrains {
        type Error = WsError;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), WsError>> {
            std::task::Poll::Pending
        }

        fn start_send(self: std::pin::Pin<&mut Self>, _: Message) -> Result<(), WsError> {
            unreachable!("never ready")
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), WsError>> {
            std::task::Poll::Pending
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), WsError>> {
            std::task::Poll::Pending
        }
    }

    /// Every write draws from one clock started at the handshake, so a session
    /// gives up exactly HUB_SILENCE after its last sign of life regardless of
    /// how many writes stalled in between. The hello is the first such write.
    #[tokio::test(start_paused = true)]
    async fn a_slow_hello_cannot_push_the_give_up_point_past_the_hubs_own_timeout() {
        let handshake = Instant::now();
        assert_eq!(remaining(handshake), HUB_SILENCE, "the first write gets the whole budget");

        // A stalled hello must fail at the budget it was handed, not one of
        // its own.
        assert!(send(
            &mut NeverDrains,
            notify("hello", serde_json::json!({})).unwrap(),
            remaining(handshake)
        )
        .await
        .is_err());
        assert_eq!(handshake.elapsed(), HUB_SILENCE, "the stall costs the budget, no more");

        // Afterwards the give-up moment stays at last_frame + HUB_SILENCE:
        // spent plus remaining is always that one window.
        for spent in [0, 30, 89, 90, 200] {
            let last_frame = Instant::now();
            tokio::time::advance(Duration::from_secs(spent)).await;
            assert_eq!(
                last_frame.elapsed() + remaining(last_frame),
                HUB_SILENCE.max(last_frame.elapsed()),
                "{spent}s in, the budget must not push the deadline out"
            );
        }
    }

    #[test]
    fn ping_tasks_keep_their_timers_unless_the_task_changed() {
        // The runtime flavour the binary uses.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _g = rt.enter();
        let (tx, _rx) = mpsc::channel(8);
        let probes = Arc::new(Probes::new(true, ""));
        let mut running = Vec::new();
        let task = |id, target: &str, interval| PingTask { id, target: target.into(), interval };

        respawn_ping_tasks(&mut running, vec![task(1, "a:1", 60), task(2, "b:2", 60)], &tx, &probes);
        assert_eq!(running.len(), 2);
        let (first, second) = (running[0].1.id(), running[1].1.id());

        // Task 1 unchanged, task 2 retargeted, task 3 added.
        respawn_ping_tasks(
            &mut running,
            vec![task(1, "a:1", 60), task(2, "c:3", 60), task(3, "d:4", 60)],
            &tx,
            &probes,
        );
        assert_eq!(running.len(), 3);
        assert_eq!(running[0].1.id(), first, "unchanged task must not be restarted");
        // A task whose target changed must be torn down, or it keeps probing
        // the old address.
        assert_ne!(running[1].1.id(), second, "a retargeted task must be restarted");

        // Interval 0 must not take the probe down: tokio's interval panics on
        // a zero period, and a panicked task stops reporting silently.
        respawn_ping_tasks(&mut running, vec![task(9, "e:5", 0)], &tx, &probes);
        rt.block_on(async { tokio::time::sleep(Duration::from_millis(50)).await });
        assert!(!running[0].1.is_finished(), "a zero interval must be clamped, not panic the probe");

        // One 64 KiB frame could carry some fifteen hundred of these; the
        // agent enforces its own ceiling rather than trusting the count.
        let flood = (0..500).map(|id| task(id, "f:6", 60)).collect();
        respawn_ping_tasks(&mut running, flood, &tx, &probes);
        assert_eq!(running.len(), MAX_PING_TASKS, "the hub does not choose how many probes run");
    }
    #[tokio::test(start_paused = true)]
    async fn dns_deadline_is_a_reported_error_not_a_lost_tcp_packet() {
        let lookup = std::future::pending::<std::io::Result<std::vec::IntoIter<std::net::SocketAddr>>>();
        assert_eq!(ping_with_lookup(lookup).await, -2);
        let lookup = std::future::ready(Err::<std::vec::IntoIter<std::net::SocketAddr>, _>(
            std::io::Error::other("dns"),
        ));
        assert_eq!(ping_with_lookup(lookup).await, -3);
    }
}
