//! How many attempts fail in a minute, for each client address and each account, and how many requests run at once.
use anyhow::Result;
use axum::{http::{HeaderMap, HeaderValue, StatusCode, header}, response::Response};
use axum_server::{Address, Server};
use chrono::Utc;
use hyper_util::rt::TokioTimer;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, errors::ErrorKind};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{collections::HashMap, net::{IpAddr, Ipv6Addr, SocketAddr}, sync::{Arc, Mutex, PoisonError, atomic::{AtomicI64, Ordering}}, time::Duration};
use tokio::{sync::{OwnedSemaphorePermit, Semaphore}, time::{Instant, timeout_at}};
use data_encoding::HEXLOWER;
use crate::{App, browsers, credentials, failure, unavailable};

/// Failed attempts in a minute. Those for an account count over all addresses.
const ADDRESS: i32 = 60;
const ACCOUNT: i32 = 8;
/// Passkey ceremonies that an address may begin in a minute. A page can begin one that nobody finishes.
const CEREMONIES: i32 = 600;

/// Requests that run at once. Each can need the 19 MiB of a password hash.
pub const PLACES: usize = 8;
/// Requests in hand, with those that wait. Any further one is refused at once.
const IN_HAND: usize = 1024;
/// The part of both that one client line can have. The others of a line wait behind each other, not before other lines.
const LINE_PLACES: usize = 4;
const LINE_IN_HAND: usize = 128;
/// The Gateway gives a sign-in ten seconds, of which Identity can take three, and every other request two.
pub const SIGN_IN: Duration = Duration::from_secs(6);
pub const STEP: Duration = Duration::from_secs(1);

/// Time for a request head, and for a connection without one. The Gateway keeps an idle connection for 90 seconds.
pub const IDLE: Duration = Duration::from_secs(180);
/// An unfinished head costs memory before any limit of this file applies.
const HEAD: usize = 32 * 1024;

/// Only HTTP/1: with both versions the time starts after the client has sent enough to tell them apart.
pub fn connections<A: Address, Acceptor>(server: Server<A, Acceptor>, idle: Duration) -> Server<A, Acceptor> {
    let mut server = server.http1_only();
    server.http_builder().http1().timer(TokioTimer::new()).header_read_timeout(idle).max_buf_size(HEAD);
    server
}

/// The Gateway's signed statement of the client's address. Its type and audience are used for nothing else.
const PROOF_HEADER: &str = "x-fp-client-address";
const PROOF_TYPE: &str = "fp-client-address+jwt";

pub struct Limits {
    places: Arc<Semaphore>,
    lines: Arc<Mutex<Lines>>,
    gateway: Option<DecodingKey>,
    /// The minute in which the log last said that the Gateway's proofs are out of time.
    reported: AtomicI64,
}

/// The requests in hand of all client lines, and of each one with the turns that it may have at once.
#[derive(Default)]
struct Lines {
    in_hand: usize,
    each: HashMap<IpAddr, (usize, Arc<Semaphore>)>,
}

/// One request in hand of a line.
struct InHand {
    lines: Arc<Mutex<Lines>>,
    line: IpAddr,
}

impl Drop for InHand {
    fn drop(&mut self) {
        let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        lines.in_hand -= 1;
        if let Some((count, _)) = lines.each.get_mut(&self.line) {
            *count -= 1;
            if *count == 0 { lines.each.remove(&self.line); }
        }
    }
}

/// A request whose line lets it ask for a place. It holds the turn until its work is done.
pub struct Turn {
    /// The client's address, worked out once: the Gateway's proof of it can expire while the request waits.
    client: IpAddr,
    _own: OwnedSemaphorePermit,
    _in_hand: InHand,
    until: Instant,
}

/// One of the places, with the turn that it was given to.
pub struct Place {
    _place: OwnedSemaphorePermit,
    _turn: Turn,
}

#[derive(Deserialize)]
struct ClientAddress { scope: String, address: IpAddr }

/// The network of an IPv6 address with this many bits. An IPv4 address stands for itself.
fn network(address: IpAddr, bits: u32) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> (128 - bits) << (128 - bits)).into(),
        address => address,
    }
}

impl Limits {
    /// GATEWAY is the public key of the Gateway before this service. Without one, a client is the peer address.
    pub fn new(gateway: Option<DecodingKey>) -> Self {
        Self { places: Arc::new(Semaphore::new(PLACES)), lines: Arc::default(), gateway, reported: AtomicI64::new(0) }
    }

    /// Waits for the turn of the client's line, and at most until WAIT is over for its place too.
    async fn turn(&self, client: IpAddr, wait: Duration) -> Option<Turn> {
        let until = Instant::now() + wait;
        // A provider gives a customer up to 256 networks of 64 bits.
        let line = network(client, 56);
        let (turns, in_hand) = {
            let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
            if lines.in_hand >= IN_HAND { return None; }
            let (count, turns) = lines.each.entry(line).or_insert_with(|| (0, Arc::new(Semaphore::new(LINE_PLACES))));
            if *count >= LINE_IN_HAND { return None; }
            *count += 1;
            let turns = turns.clone();
            lines.in_hand += 1;
            (turns, InHand { lines: self.lines.clone(), line })
        };
        let own = timeout_at(until, turns.acquire_owned()).await.ok()?.ok()?;
        Some(Turn { client, _own: own, _in_hand: in_hand, until })
    }

    async fn place(&self, turn: Turn) -> Option<Place> {
        let place = timeout_at(turn.until, self.places.clone().acquire_owned()).await.ok()?.ok()?;
        Some(Place { _place: place, _turn: turn })
    }

    fn stated(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let mut values = headers.get_all(PROOF_HEADER).iter();
        let (proof, None) = (values.next()?.to_str().ok()?, values.next()) else { return None };
        if decode_header(proof).ok()?.typ.as_deref() != Some(PROOF_TYPE) { return None; }
        let mut rules = Validation::new(Algorithm::EdDSA);
        rules.set_audience(&["fp.auth"]);
        rules.set_required_spec_claims(&["aud", "exp"]);
        rules.leeway = 5;
        let claims = match decode::<ClientAddress>(proof, self.gateway.as_ref()?, &rules) {
            Ok(proof) => proof.claims,
            Err(error) => {
                // The signature was right, so this is the Gateway and not a client.
                if matches!(error.kind(), ErrorKind::ExpiredSignature) && self.first_in(window()) {
                    eprintln!("fp_auth ignores the client addresses of the Gateway, because its proofs have expired: compare the clocks of both. Until then all clients share one limit");
                }
                return None;
            }
        };
        (claims.scope == "auth:client-address").then_some(claims.address)
    }

    /// Whether this is the first report in that minute.
    fn first_in(&self, minute: i64) -> bool { self.reported.swap(minute, Ordering::Relaxed) != minute }

    /// The address that the Gateway states, or that of the caller itself.
    fn client(&self, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
        network(self.stated(headers).unwrap_or(peer.ip()), 64)
    }
}

/// One attempt. It counts as failed until `succeeded`, also if the caller gives up.
pub struct Attempt {
    db: PgPool,
    window: i64,
    counts: Counts,
    place: Option<Place>,
}

type Counts = Vec<([u8; 32], i32)>;

fn window() -> i64 { Utc::now().timestamp().div_euclid(60) }

async fn exceeded(db: &PgPool, counts: &Counts) -> Result<bool> {
    for (principal, limit) in counts {
        let attempts: Option<i32> = sqlx::query_scalar("SELECT attempts FROM auth_budget WHERE principal=$1 AND budget_window=$2")
            .bind(principal).bind(window()).fetch_optional(db).await?;
        if attempts.is_some_and(|attempts| attempts >= *limit) { return Ok(true); }
    }
    Ok(false)
}

fn limited() -> Response {
    let mut res = failure(StatusCode::TOO_MANY_REQUESTS,"RATE_LIMITED");
    res.headers_mut().insert(header::RETRY_AFTER,HeaderValue::from_static("60"));
    res
}

impl Attempt {
    /// Runs WORK, which needs the memory of a password hash, on a thread of its own. Such work goes on when the caller
    /// gives up, so the place goes with it and is free only when it has ended.
    pub async fn blocking<T: Send + 'static>(&mut self, work: impl FnOnce() -> T + Send + 'static) -> Result<T> {
        let place = self.place.take();
        let (place, done) = tokio::task::spawn_blocking(move || { let done = work(); (place, done) }).await?;
        self.place = place;
        Ok(done)
    }

    /// Counts the attempt before it is checked, so that parallel attempts cannot exceed a limit together.
    async fn count(&self) -> Result<bool> {
        let mut tx = credentials::begin(&self.db).await?;
        for (principal, limit) in &self.counts {
            let counted = sqlx::query("INSERT INTO auth_budget (principal,budget_window,attempts) VALUES ($1,$2,1)
                ON CONFLICT (principal,budget_window) DO UPDATE SET attempts=auth_budget.attempts+1
                WHERE auth_budget.attempts<$3")
                .bind(principal).bind(self.window).bind(limit).execute(&mut *tx).await?.rows_affected() == 1;
            // A refused attempt counts nowhere: the earlier count is rolled back.
            if !counted { return Ok(false); }
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Gives the count back. If that fails, the attempt stays counted for the rest of its minute.
    pub async fn succeeded(&self) {
        for (principal, _) in &self.counts {
            let _ = sqlx::query("UPDATE auth_budget SET attempts=attempts-1
                WHERE principal=$1 AND budget_window=$2 AND attempts>0")
                .bind(principal).bind(self.window).execute(&self.db).await;
        }
    }
}

impl App {
    pub async fn turn(&self, headers: &HeaderMap, peer: SocketAddr, wait: Duration) -> Result<Turn, Response> {
        self.limits.turn(self.limits.client(headers, peer), wait).await.ok_or_else(unavailable)
    }

    /// The place of a request that cannot fail for its client, such as a sign-out.
    pub async fn place(&self, headers: &HeaderMap, peer: SocketAddr, wait: Duration) -> Result<Place, Response> {
        let turn = self.turn(headers, peer, wait).await?;
        self.limits.place(turn).await.ok_or_else(unavailable)
    }

    /// Admits one attempt of the client, for an account if the request names one. A browser that knows the account has
    /// a limit of its own instead of those of the address and the account.
    pub async fn attempt(&self, headers: &HeaderMap, peer: SocketAddr, account: Option<&str>, wait: Duration)
        -> Result<Attempt, Response>
    {
        let turn = self.turn(headers, peer, wait).await?;
        self.attempt_in(turn, headers, account).await
    }

    pub async fn attempt_in(&self, turn: Turn, headers: &HeaderMap, account: Option<&str>) -> Result<Attempt, Response> {
        if let Some(login) = account
            && let Some(browser) = browsers::known(&self.db, headers, login).await.map_err(|_| unavailable())?
        {
            return self.admit(vec![(format!("browser:{}:{login}", HEXLOWER.encode(&browser)), ACCOUNT)], turn).await;
        }
        let mut counts = vec![(format!("address:{}", turn.client), ADDRESS)];
        // An unknown account counts like any other, so the limit does not tell which ones exist.
        if let Some(login) = account { counts.push((format!("account:{login}"), ACCOUNT)); }
        self.admit(counts, turn).await
    }

    pub async fn ceremony(&self, headers: &HeaderMap, peer: SocketAddr, wait: Duration) -> Result<Attempt, Response> {
        let turn = self.turn(headers, peer, wait).await?;
        self.admit(vec![(format!("ceremonies:{}", turn.client), CEREMONIES)], turn).await
    }

    async fn admit(&self, counts: Vec<(String, i32)>, turn: Turn) -> Result<Attempt, Response> {
        let counts = counts.into_iter().map(|(name, limit)| (Sha256::digest(name).into(), limit)).collect();
        // A client above its limit does not take the place of others in the queue.
        if exceeded(&self.db, &counts).await.map_err(|_| unavailable())? { return Err(limited()); }
        let place = self.limits.place(turn).await.ok_or_else(unavailable)?;
        let attempt = Attempt { db: self.db.clone(), window: window(), counts, place: Some(place) };
        if !attempt.count().await.map_err(|_| unavailable())? { return Err(limited()); }
        Ok(attempt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};
    use serde_json::{Value, json};

    fn proof(key: &[u8], kind: &str, change: Value) -> HeaderMap {
        let mut claims = json!({"iss":"owner-app","sub":"owner-app","aud":"fp.auth","scope":"auth:client-address",
            "exp":Utc::now().timestamp()+4,"address":"192.0.2.7"});
        for (name, value) in change.as_object().unwrap() { claims[name] = value.clone(); }
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(kind.into());
        let token = encode(&header, &claims, &EncodingKey::from_ed_der(key)).unwrap();
        HeaderMap::from_iter([(PROOF_HEADER.parse::<header::HeaderName>().unwrap(), token.parse().unwrap())])
    }

    #[test]
    fn only_the_gateway_states_the_address_of_a_client() {
        let [gateway, other] = [(); 2].map(|_| Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap());
        let (gateway, other) = (gateway.as_ref(), other.as_ref());
        let public = Ed25519KeyPair::from_pkcs8(gateway).unwrap();
        let limits = Limits::new(Some(DecodingKey::from_ed_der(public.public_key().as_ref())));
        let client = |headers: &HeaderMap| limits.client(headers, "10.0.0.2:1".parse().unwrap()).to_string();
        assert_eq!(client(&proof(gateway, PROOF_TYPE, json!({}))), "192.0.2.7");
        assert_eq!(client(&proof(gateway, PROOF_TYPE, json!({"address":"2001:db8:1:2:3:4:5:6"}))), "2001:db8:1:2::");
        assert_eq!(client(&proof(gateway, PROOF_TYPE, json!({"address":"::ffff:192.0.2.8"}))), "192.0.2.8");
        for refused in [
            proof(other, PROOF_TYPE, json!({})),
            // The Gateway signs its other proofs with the same key.
            proof(gateway, "JWT", json!({})),
            proof(gateway, PROOF_TYPE, json!({"aud":"fp.identity"})),
            proof(gateway, PROOF_TYPE, json!({"scope":"identity:establish"})),
            proof(gateway, PROOF_TYPE, json!({"exp":Utc::now().timestamp()-10})),
            proof(gateway, PROOF_TYPE, json!({"address":"localhost"})),
            HeaderMap::from_iter([(PROOF_HEADER.parse::<header::HeaderName>().unwrap(), HeaderValue::from_static("192.0.2.7"))]),
        ] {
            assert_eq!(client(&refused), "10.0.0.2");
        }
        // Only an expired proof of the Gateway itself was reported, and once in a minute.
        let reported = limits.reported.load(Ordering::Relaxed);
        assert!(reported != 0 && !limits.first_in(reported) && limits.first_in(reported + 1));
        let strangers = Limits::new(Some(DecodingKey::from_ed_der(public.public_key().as_ref())));
        strangers.stated(&proof(other, PROOF_TYPE, json!({"exp":Utc::now().timestamp()-10})));
        assert_eq!(strangers.reported.load(Ordering::Relaxed), 0);
        let mut twice = proof(gateway, PROOF_TYPE, json!({}));
        twice.append(PROOF_HEADER, twice[PROOF_HEADER].clone());
        assert_eq!(client(&twice), "10.0.0.2");
        assert_eq!(Limits::new(None).client(&proof(gateway, PROOF_TYPE, json!({})), "10.0.0.2:1".parse().unwrap()).to_string(), "10.0.0.2");
    }

    fn line(number: u32) -> IpAddr { IpAddr::V4(number.into()) }

    async fn place(limits: &Limits, client: IpAddr, wait: Duration) -> Option<Place> {
        limits.place(limits.turn(client, wait).await?).await
    }

    const MOMENT: Duration = Duration::from_millis(20);
    const LONG: Duration = Duration::from_secs(30);

    #[tokio::test]
    async fn one_line_never_takes_every_place() {
        let limits = Arc::new(Limits::new(None));
        let mut held = Vec::new();
        // The networks of one customer are one line.
        for number in 0..LINE_PLACES { held.push(place(&limits, format!("2001:db8:1:{number:x}::1").parse().unwrap(), MOMENT).await.unwrap()); }
        assert!(place(&limits, "2001:db8:1:ff::1".parse().unwrap(), MOMENT).await.is_none());
        // Whatever else that line asks for waits behind its own requests, and only so many.
        let waiting: Vec<_> = (LINE_PLACES..LINE_IN_HAND).map(|number| {
            let limits = limits.clone();
            tokio::spawn(async move { place(&limits, format!("2001:db8:1:{number:x}::1").parse().unwrap(), LONG).await.is_some() })
        }).collect();
        while limits.lines.lock().unwrap().in_hand < LINE_IN_HAND { tokio::task::yield_now().await; }
        assert!(limits.turn("2001:db8:1::1".parse().unwrap(), LONG).await.is_none(), "the line has an end");
        assert!(place(&limits, "2001:db8:1:100::1".parse().unwrap(), Duration::ZERO).await.is_some(), "another line does not wait");
        drop(held);
        for request in waiting { assert!(request.await.unwrap()); }
        let lines = limits.lines.lock().unwrap();
        assert!(lines.in_hand == 0 && lines.each.is_empty(), "nothing remains of requests that ended");
    }

    #[tokio::test]
    async fn all_lines_together_have_an_end() {
        let limits = Limits::new(None);
        let mut held = Vec::new();
        for number in 0..PLACES as u32 { held.push(place(&limits, line(number), MOMENT).await.unwrap()); }
        assert!(place(&limits, line(1000), MOMENT).await.is_none());
        let turns = many_turns(&limits, IN_HAND - PLACES).await;
        assert!(limits.turn(line(1_000_000), LONG).await.is_none());
        drop(turns);
        assert!(limits.turn(line(1_000_000), LONG).await.is_some());
    }

    async fn many_turns(limits: &Limits, count: usize) -> Vec<Turn> {
        let mut turns = Vec::new();
        for number in 0..count { turns.push(limits.turn(line(5000 + number as u32), MOMENT).await.unwrap()); }
        turns
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_without_a_complete_head_ends() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let router = axum::Router::new().route("/", axum::routing::get(|| async { "answer" }));
        tokio::spawn(connections(axum_server::from_tcp(listener).unwrap(), 25 * MOMENT).serve(router.into_make_service()));
        for (sent, answered) in [
            ("", false),
            ("PRI ", false),
            ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\u{4}\0\0\0\0\0", false),
            ("GET / HTTP/1.1\r\nHost: loc", false),
            ("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", true),
        ] {
            let received = tokio::task::spawn_blocking(move || {
                let mut client = std::net::TcpStream::connect(address).unwrap();
                client.set_read_timeout(Some(LONG)).unwrap();
                client.write_all(sent.as_bytes()).unwrap();
                let mut received = Vec::new();
                client.read_to_end(&mut received).map(|_| received)
            }).await.unwrap().unwrap_or_else(|error| panic!("{sent:?} stays open: {error}"));
            assert_eq!(received.ends_with(b"answer"), answered, "{sent:?}");
        }
    }

    /// The hash goes on without its caller. A place that is free before it ends lets more of them run than there are places.
    #[tokio::test(flavor = "multi_thread")]
    async fn work_whose_caller_left_keeps_its_place() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let limits = Arc::new(Limits::new(None));
        let db = PgPool::connect_lazy("postgresql://localhost/none").unwrap();
        let (running, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let callers: Vec<_> = (0..60).map(|number| {
            let (limits, db, running, most) = (limits.clone(), db.clone(), running.clone(), most.clone());
            tokio::spawn(async move {
                let place = place(&limits, line(number), LONG).await;
                let mut attempt = Attempt { db, window: 0, counts: Vec::new(), place };
                attempt.blocking(move || {
                    most.fetch_max(running.fetch_add(1, SeqCst) + 1, SeqCst);
                    std::thread::sleep(MOMENT);
                    running.fetch_sub(1, SeqCst);
                }).await
            })
        }).collect();
        for caller in callers {
            tokio::time::sleep(Duration::from_millis(5)).await;
            caller.abort();
        }
        while limits.lines.lock().unwrap().in_hand > 0 { tokio::time::sleep(MOMENT).await; }
        assert_eq!(running.load(SeqCst), 0);
        assert!((1..=PLACES).contains(&most.load(SeqCst)), "{} ran at once", most.load(SeqCst));
    }
}
