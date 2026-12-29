//! Browsers on which an account has signed in before. Attempts from one are limited on their own, so others who guess
//! at the account, or fail at the same address, do not keep its owner out.
//!
//! The browser holds a random token in a cookie and this service only its digest. It grants nothing but that limit:
//! every sign-in still needs all factors.
use anyhow::Result;
use axum::{http::{HeaderMap, HeaderValue, header}, response::Response};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;
use crate::credentials;

const COOKIE: &str = "__Host-fp_browser";
/// Each sign-in starts them again.
const DAYS: i32 = 90;
/// An account that signs in on more browsers loses the one that signed in longest ago.
const MOST: i64 = 20;

/// The current password and authenticator of account a. Any change of them ends what a browser was known for.
const CREDENTIALS: &str = "sha256(convert_to(a.password_hash,'UTF8')||a.encrypted_totp)";

fn digest(headers: &HeaderMap) -> Option<[u8; 32]> {
    let mut values = headers.get_all(header::COOKIE).iter().filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';')).filter_map(|part| part.trim().split_once('='))
        .filter(|(name, _)| *name == COOKIE).map(|(_, value)| value);
    let (Some(token), None) = (values.next(), values.next()) else { return None };
    credentials::valid_recovery(token).then(|| Sha256::digest(token).into())
}

/// The digest of the browser's token, if this account has signed in with it.
pub async fn known(db: &PgPool, headers: &HeaderMap, login: &str) -> Result<Option<[u8; 32]>> {
    let Some(digest) = digest(headers) else { return Ok(None) };
    let known: bool = sqlx::query_scalar(&format!("SELECT EXISTS(SELECT 1 FROM known_browser b JOIN local_account a ON a.id=b.account_id
        WHERE b.digest=$1 AND a.login=$2 AND a.enabled AND b.expires_at>clock_timestamp() AND b.credentials={CREDENTIALS})"))
        .bind(digest).bind(login).fetch_one(db).await?;
    Ok(known.then_some(digest))
}

/// Remembers the browser of a completed sign-in under a new token, which keeps what other accounts had with the old one.
pub async fn remember(db: &mut PgConnection, headers: &HeaderMap, account: Uuid) -> Result<String> {
    let token = URL_SAFE_NO_PAD.encode(credentials::random::<32>()?);
    let new: [u8; 32] = Sha256::digest(&token).into();
    if let Some(old) = digest(headers) {
        sqlx::query("DELETE FROM known_browser WHERE digest=$1 AND account_id=$2").bind(old).bind(account).execute(&mut *db).await?;
        sqlx::query("UPDATE known_browser SET digest=$2 WHERE digest=$1").bind(old).bind(new).execute(&mut *db).await?;
    }
    sqlx::query(&format!("INSERT INTO known_browser (digest,account_id,credentials,expires_at)
        SELECT $1,a.id,{CREDENTIALS},clock_timestamp()+make_interval(days=>$3) FROM local_account a WHERE a.id=$2"))
        .bind(new).bind(account).bind(DAYS).execute(&mut *db).await?;
    sqlx::query("DELETE FROM known_browser WHERE account_id=$1 AND digest IN
        (SELECT digest FROM known_browser WHERE account_id=$1 ORDER BY expires_at DESC OFFSET $2)")
        .bind(account).bind(MOST).execute(&mut *db).await?;
    Ok(token)
}

pub async fn forget(db: &mut PgConnection, account: Uuid) -> Result<()> {
    sqlx::query("DELETE FROM known_browser WHERE account_id=$1").bind(account).execute(db).await?;
    Ok(())
}

pub fn set_cookie(res: &mut Response, token: &str) {
    let cookie = format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}", i64::from(DAYS) * 86400);
    if let Ok(cookie) = HeaderValue::from_str(&cookie) { res.headers_mut().append(header::SET_COOKIE, cookie); }
}
