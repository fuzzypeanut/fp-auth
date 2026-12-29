//! How many attempts fail in a minute, for each client address and each account, and how many requests run at once.
use anyhow::Result;
use axum::{http::{HeaderMap, HeaderValue, StatusCode, header}, response::Response};
use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{net::{IpAddr, Ipv6Addr, SocketAddr}, sync::Arc, time::Duration};
use tokio::{sync::{OwnedSemaphorePermit, Semaphore}, time::timeout};
use data_encoding::HEXLOWER;
use crate::{App, browsers, failure, unavailable};

/// Failed attempts in a minute. Those for an account count over all addresses.
const ADDRESS: i32 = 60;
const ACCOUNT: i32 = 8;
/// Passkey ceremonies that an address may begin in a minute. A page can begin one that nobody finishes.
const CEREMONIES: i32 = 600;

/// Requests that run at once. Each can need the 19 MiB of a password hash.
pub const PLACES: usize = 8;
/// Requests that wait for a place. Any further one is refused at once.
const WAITING: usize = 256;
/// The Gateway gives a sign-in ten seconds, of which Identity can take three, and every other request two.
pub const SIGN_IN: Duration = Duration::from_secs(6);
pub const STEP: Duration = Duration::from_secs(1);

/// The Gateway's signed statement of the client's address. Its type and audience are used for nothing else.
const PROOF_HEADER: &str = "x-fp-client-address";
const PROOF_TYPE: &str = "fp-client-address+jwt";

pub struct Limits {
    places: Arc<Semaphore>,
    waiting: Semaphore,
    gateway: Option<DecodingKey>,
}

#[derive(Deserialize)]
struct ClientAddress { scope: String, address: IpAddr }

/// One client can have many IPv6 addresses, but they share a network of 64 bits.
fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() >> 64 << 64).into(),
        address => address,
    }
}

impl Limits {
    /// GATEWAY is the public key of the Gateway before this service. Without one, a client is the peer address.
    pub fn new(gateway: Option<DecodingKey>) -> Self {
        Self { places: Arc::new(Semaphore::new(PLACES)), waiting: Semaphore::new(WAITING), gateway }
    }

    pub async fn place(&self, wait: Duration) -> Option<OwnedSemaphorePermit> {
        if let Ok(place) = self.places.clone().try_acquire_owned() { return Some(place); }
        let _waiting = self.waiting.try_acquire().ok()?;
        timeout(wait, self.places.clone().acquire_owned()).await.ok()?.ok()
    }

    fn stated(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let mut values = headers.get_all(PROOF_HEADER).iter();
        let (proof, None) = (values.next()?.to_str().ok()?, values.next()) else { return None };
        if decode_header(proof).ok()?.typ.as_deref() != Some(PROOF_TYPE) { return None; }
        let mut rules = Validation::new(Algorithm::EdDSA);
        rules.set_audience(&["fp.auth"]);
        rules.set_required_spec_claims(&["aud", "exp"]);
        rules.leeway = 5;
        let claims = decode::<ClientAddress>(proof, self.gateway.as_ref()?, &rules).ok()?.claims;
        (claims.scope == "auth:client-address").then_some(claims.address)
    }

    /// The address that the Gateway states, or that of the caller itself.
    fn client(&self, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
        network(self.stated(headers).unwrap_or(peer.ip()))
    }
}

/// One attempt. It counts as failed until `succeeded`, also if the caller gives up.
pub struct Attempt {
    db: PgPool,
    window: i64,
    counts: Counts,
    _place: OwnedSemaphorePermit,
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
    /// Counts the attempt before it is checked, so that parallel attempts cannot exceed a limit together.
    async fn count(&self) -> Result<bool> {
        let mut tx = self.db.begin().await?;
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
    /// Admits one attempt of the client, for an account if the request names one. A browser that knows the account has
    /// a limit of its own instead of those of the address and the account.
    pub async fn attempt(&self, headers: &HeaderMap, peer: SocketAddr, account: Option<&str>, wait: Duration)
        -> Result<Attempt, Response>
    {
        if let Some(login) = account
            && let Some(browser) = browsers::known(&self.db, headers, login).await.map_err(|_| unavailable())?
        {
            return self.admit(vec![(format!("browser:{}:{login}", HEXLOWER.encode(&browser)), ACCOUNT)], wait).await;
        }
        let address = self.limits.client(headers, peer);
        let mut counts = vec![(format!("address:{address}"), ADDRESS)];
        // An unknown account counts like any other, so the limit does not tell which ones exist.
        if let Some(login) = account { counts.push((format!("account:{login}"), ACCOUNT)); }
        self.admit(counts, wait).await
    }

    pub async fn ceremony(&self, headers: &HeaderMap, peer: SocketAddr, wait: Duration) -> Result<Attempt, Response> {
        let address = self.limits.client(headers, peer);
        self.admit(vec![(format!("ceremonies:{address}"), CEREMONIES)], wait).await
    }

    async fn admit(&self, counts: Vec<(String, i32)>, wait: Duration) -> Result<Attempt, Response> {
        let counts = counts.into_iter().map(|(name, limit)| (Sha256::digest(name).into(), limit)).collect();
        // A client above its limit does not take the place of others in the queue.
        if exceeded(&self.db, &counts).await.map_err(|_| unavailable())? { return Err(limited()); }
        let place = self.limits.place(wait).await.ok_or_else(unavailable)?;
        let attempt = Attempt { db: self.db.clone(), window: window(), counts, _place: place };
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
        let mut twice = proof(gateway, PROOF_TYPE, json!({}));
        twice.append(PROOF_HEADER, twice[PROOF_HEADER].clone());
        assert_eq!(client(&twice), "10.0.0.2");
        assert_eq!(Limits::new(None).client(&proof(gateway, PROOF_TYPE, json!({})), "10.0.0.2:1".parse().unwrap()).to_string(), "10.0.0.2");
    }

    #[tokio::test]
    async fn requests_wait_a_moment_for_a_place_and_only_so_many() {
        let limits = Arc::new(Limits::new(None));
        let mut held = Vec::new();
        for _ in 0..PLACES { held.push(limits.place(Duration::ZERO).await.unwrap()); }
        assert!(limits.place(Duration::from_millis(20)).await.is_none());
        let waiting: Vec<_> = (0..WAITING).map(|_| {
            let limits = limits.clone();
            tokio::spawn(async move { limits.place(Duration::from_secs(5)).await.is_some() })
        }).collect();
        while limits.waiting.available_permits() > 0 { tokio::task::yield_now().await; }
        assert!(limits.place(Duration::from_secs(5)).await.is_none(), "the queue has an end");
        drop(held);
        for request in waiting { assert!(request.await.unwrap()); }
    }
}
