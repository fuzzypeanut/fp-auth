mod audit;
mod authenticator;
mod browsers;
mod credentials;
mod enrollment;
mod limits;
mod passkeys;

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use axum_server::tls_rustls::RustlsConfig;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use credentials::Factors;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, encode};
use limits::{Attempt, SIGN_IN, STEP};
use reqwest::{Certificate, Client, Url};
use ring::aead::LessSafeKey;
use serde::Deserialize;
use serde_json::{Value,json};
use sqlx::{PgPool, postgres::{PgConnectOptions,PgPoolOptions,PgSslMode}};
use std::{env, fs, net::SocketAddr, str::FromStr, sync::Arc, time::Duration};
use uuid::Uuid;
use webauthn_rs::prelude::{Webauthn, WebauthnBuilder};

const COOKIE: &str = "__Host-fp_session";

struct App {
    db: PgPool,
    key: LessSafeKey,
    dummy: String,
    limits: limits::Limits,
    identity: Url,
    browser_origin: String,
    client: Client,
    proof_key: EncodingKey,
    proof_key_id: Option<String>,
    webauthn: Webauthn,
    workload: String,
    provider: String,
    issuer: String,
}

impl App {
    fn proof(&self, subject: &str, scope: &str) -> Result<String> {
        self.bound_proof(subject,scope,None)
    }

    fn bound_proof(&self, subject: &str, scope: &str, digest: Option<&str>) -> Result<String> {
        let now = Utc::now().timestamp();
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = self.proof_key_id.clone();
        Ok(encode(&header, &json!({
            "iss":self.workload,"aud":"fp.identity","sub":subject,
            "iat":now,"nbf":now,"exp":now+if digest.is_some() {5} else {30},"jti":Uuid::new_v4(),"scope":scope,
            "account_command_digest":digest,
            "provider_id":self.provider,"upstream_issuer":self.issuer
        }), &self.proof_key)?)
    }

    fn origin_matches(&self, headers: &HeaderMap) -> bool {
        headers.get_all(header::ORIGIN).iter().count() == 1
            && headers.get(header::ORIGIN).and_then(|value| value.to_str().ok())
                == Some(self.browser_origin.as_str())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialRequest {
    login: String,
    password: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Session {
    handle: String,
    actor_id: Uuid,
    expires_at: DateTime<Utc>,
}

fn response(status: StatusCode, value: Value) -> Response {
    (status, [(header::CACHE_CONTROL,"no-store")], Json(value)).into_response()
}

fn failure(status: StatusCode, code: &str) -> Response {
    response(status,json!({"code":code,"message":"Authentication request rejected","requestId":Uuid::new_v4()}))
}

fn unavailable() -> Response {
    failure(StatusCode::SERVICE_UNAVAILABLE,"AUTHENTICATION_UNAVAILABLE")
}

fn https_origin(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    ensure!(url.scheme() == "https" && url.host().is_some() && url.username().is_empty()
        && url.password().is_none() && url.path() == "/" && url.query().is_none()
        && url.fragment().is_none() && raw == url.origin().ascii_serialization(),
        "an exact HTTPS origin is required");
    Ok(url)
}

/// Creates a session at Identity. None means that Identity refused this account. An error leaves the outcome open.
async fn establish(app: &App, subject: Uuid) -> Result<Option<Session>> {
    let url = app.identity.join("/internal/v1/identity/sessions")?;
    let reply = app.client.post(url).bearer_auth(app.proof(&subject.to_string(),"identity:establish")?)
        .send().await?;
    if reply.status() == StatusCode::FORBIDDEN { return Ok(None); }
    ensure!(reply.status() == StatusCode::CREATED,"session establishment rejected");
    let session: Session = reply.json().await?;
    ensure!(credentials::valid_recovery(&session.handle) && session.expires_at > Utc::now(),
        "invalid session result");
    Ok(Some(session))
}

/// Audit names the canonical account as the target of this account's credential changes.
async fn remember_actor(db: impl sqlx::PgExecutor<'_>, subject: Uuid, session: &Session) -> Result<()> {
    sqlx::query("UPDATE local_account SET canonical_actor=$2 WHERE id=$1 AND canonical_actor IS DISTINCT FROM $2")
        .bind(subject).bind(session.actor_id).execute(db).await?;
    Ok(())
}

/// Signs in with a password and a code. The code is spent in one transaction with the creation of the session, so a
/// request that Identity does not answer, or that the Gateway gives up, leaves it valid. The session leaves this
/// service only after the commit, so one code never gives two. Identity may keep a session whose handle nobody
/// received. A refusal by Identity spends the code.
async fn sign_in(app: &App, headers: &HeaderMap, factors: Factors, mut attempt: Attempt) -> Result<Response> {
    let Some((mut tx, (subject, ..))) = credentials::accept_factors(&app.db,&app.key,&app.dummy,factors,&mut attempt).await?
        else { return Ok(failure(StatusCode::UNAUTHORIZED,"AUTHENTICATION_REQUIRED")) };
    let reply = unless_dropped(app,subject,async {
        let reply = begin_session(app,&mut tx,headers,subject).await?;
        tx.commit().await?;
        Ok::<_,anyhow::Error>(reply)
    }).await;
    attempt.succeeded().await;
    reply
}

/// The session of an account whose factors were right, and the browser that it is remembered in. An account that
/// Identity refuses, for example because it is suspended, is remembered nowhere any more.
async fn begin_session(app: &App, db: &mut sqlx::PgConnection, headers: &HeaderMap, subject: Uuid) -> Result<Response> {
    let Some(session) = establish(app,subject).await? else {
        browsers::forget(db,subject).await?;
        return Ok(unavailable());
    };
    remember_actor(&mut *db,subject,&session).await?;
    let browser = browsers::remember(db,headers,subject).await?;
    let mut res = session_response(session);
    browsers::set_cookie(&mut res,&browser);
    Ok(res)
}

/// Finishes a sign-in whose factors were right. If the caller drops the connection meanwhile, that gets an event of its
/// own, because the transaction of the sign-in rolls back with everything that it recorded.
async fn unless_dropped<T>(app: &App, subject: Uuid, finish: impl Future<Output = T>) -> T {
    struct Dropped(Option<(PgPool, Uuid)>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            let Some((db, subject)) = self.0.take() else { return };
            tokio::spawn(async move {
                let recorded = async {
                    let mut tx = credentials::begin(&db).await?;
                    credentials::record(&mut tx,"sign_in_dropped",Some(subject)).await?;
                    Ok::<_,anyhow::Error>(tx.commit().await?)
                };
                if recorded.await.is_err() { eprintln!("fp_auth could not record a dropped sign-in"); }
            });
        }
    }
    let mut dropped = Dropped(Some((app.db.clone(),subject)));
    let finished = finish.await;
    dropped.0 = None;
    finished
}

enum PasswordOperation { Login, Recover, RotateRecovery, ReplaceAuthenticator, ChangePassword(String), RemovePasskeys(Option<Uuid>), ManageAdministrator(AdministratorMutation), ResetAuthenticator(ResetCommand), IssueDevice(DeviceIssue) }

async fn password_flow(app: Arc<App>, peer: SocketAddr, headers: HeaderMap,
    supplied: Result<Json<CredentialRequest>,JsonRejection>, operation: PasswordOperation) -> Response {
    if !app.origin_matches(&headers) {
        return failure(StatusCode::FORBIDDEN,"ACCESS_DENIED");
    }
    let Ok(Json(body)) = supplied else { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST") };
    // Authenticator replacement accepts a recovery code because the current seed may be lost.
    let recovery = match operation {
        PasswordOperation::Recover => true,
        PasswordOperation::ReplaceAuthenticator => credentials::valid_recovery(&body.code),
        _ => false,
    };
    let valid_code = if recovery { credentials::valid_recovery(&body.code) }
        else { body.code.len() == 6 && body.code.bytes().all(|b| b.is_ascii_digit()) };
    if !credentials::valid_login(&body.login) || !(1..=512).contains(&body.password.len()) || !valid_code {
        return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST");
    }
    let mut handles = session_handles(&headers);
    if let PasswordOperation::ChangePassword(replacement) = &operation
        && (!(15..=512).contains(&replacement.len()) || replacement == &body.password) {
        return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST");
    }
    let handle = if matches!(operation, PasswordOperation::RotateRecovery | PasswordOperation::ReplaceAuthenticator
        | PasswordOperation::ChangePassword(_)
        | PasswordOperation::RemovePasskeys(_) | PasswordOperation::ManageAdministrator(_)
        | PasswordOperation::ResetAuthenticator(_) | PasswordOperation::IssueDevice(_)) {
        match (handles.next(), handles.next()) {
            (Some(handle), None) if credentials::valid_recovery(handle) => Some(handle),
            _ => return failure(StatusCode::UNAUTHORIZED,"AUTHENTICATION_REQUIRED"),
        }
    } else { None };
    let signs_in = matches!(operation, PasswordOperation::Login | PasswordOperation::Recover);
    let mut attempt = match app.attempt(&headers,peer,Some(&body.login),if signs_in { SIGN_IN } else { STEP }).await {
        Ok(attempt) => attempt,
        Err(refused) => return refused,
    };
    let factors = Factors { login:body.login,password:body.password,code:body.code,recovery };
    if signs_in { return sign_in(&app,&headers,factors,attempt).await.unwrap_or_else(|_| unavailable()); }
    match credentials::verify_factors(&app.db,&app.key,&app.dummy,factors,&mut attempt).await {
        Ok(Some((subject,previous,generation))) => {
            attempt.succeeded().await;
            // Identity itself binds administrator commands to the session's exact verified subject.
            if let Some(handle) = handle && !matches!(operation,
                PasswordOperation::ManageAdministrator(_) | PasswordOperation::ResetAuthenticator(_)) {
                if let Err(response) = verify_credential_session(&app,subject,handle).await { return response; }
            }
            match operation {
                PasswordOperation::RotateRecovery => match credentials::rotate_recovery_codes(&app.db,subject).await {
                    Ok(codes) => response(StatusCode::OK,json!({"codes":codes})),
                    Err(_) => unavailable(),
                },
                PasswordOperation::ReplaceAuthenticator => match handle {
                    Some(handle) => authenticator::start(&app,subject,handle).await,
                    None => failure(StatusCode::UNAUTHORIZED,"AUTHENTICATION_REQUIRED"),
                },
                PasswordOperation::ChangePassword(replacement) =>
                    match credentials::change_password(&app.db,subject,&previous,replacement,&mut attempt).await {
                        Ok(true) => response(StatusCode::OK,json!({"status":"changed"})),
                        Ok(false) => failure(StatusCode::CONFLICT,"PASSWORD_CHANGED"),
                        Err(_) => unavailable(),
                    },
                PasswordOperation::RemovePasskeys(key) =>
                    match credentials::remove_passkeys(&app.db,subject,&previous,generation,key).await {
                        Ok(true) => response(StatusCode::OK,json!({"status":"removed"})),
                        Ok(false) => failure(StatusCode::CONFLICT,"CREDENTIAL_CHANGED"),
                        Err(_) => unavailable(),
                    },
                PasswordOperation::ManageAdministrator(change) => match handle {
                    Some(handle) => change_administrator(&app,subject,handle,change).await,
                    None => failure(StatusCode::UNAUTHORIZED,"AUTHENTICATION_REQUIRED"),
                },
                PasswordOperation::ResetAuthenticator(command) => match handle {
                    Some(handle) => reset_authenticator(&app,subject,handle,command).await,
                    None => failure(StatusCode::UNAUTHORIZED,"AUTHENTICATION_REQUIRED"),
                },
                PasswordOperation::IssueDevice(input) => match handle {
                    Some(handle) => issue_device(&app,subject,handle,input).await,
                    None => failure(StatusCode::UNAUTHORIZED,"AUTHENTICATION_REQUIRED"),
                },
                PasswordOperation::Login | PasswordOperation::Recover => unavailable(),
            }
        }
        Ok(None) => failure(StatusCode::UNAUTHORIZED,"AUTHENTICATION_REQUIRED"),
        Err(_) => unavailable(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceIssueRequest {
    login: String,
    password: String,
    code: String,
    organization: String,
    name: String,
    books: Vec<String>,
    protocol: Option<String>,
}

struct DeviceIssue {
    organization: String,
    name: String,
    books: Vec<String>,
    protocol: Option<String>,
}

async fn create_device(State(app): State<Arc<App>>, ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap, supplied: Result<Json<DeviceIssueRequest>,JsonRejection>) -> Response
{
    let Ok(Json(input)) = supplied else { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST") };
    let credentials = CredentialRequest { login:input.login, password:input.password, code:input.code };
    password_flow(app,peer,headers,Ok(Json(credentials)),PasswordOperation::IssueDevice(DeviceIssue {
        organization:input.organization,name:input.name,books:input.books,protocol:input.protocol
    })).await
}

async fn issue_device(app:&App,subject:Uuid,handle:&str,input:DeviceIssue) -> Response {
    let Ok(url) = app.identity.join("/internal/v1/identity/devices/issue") else {return unavailable()};
    let mut data = json!({"handle":handle,"organization":input.organization,"name":input.name,"books":input.books});
    if let Some(protocol) = input.protocol {
        if !matches!(protocol.as_str(), "carddav" | "caldav" | "webdav") { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST") }
        data["protocol"] = json!(protocol);
    }
    let Ok(bytes) = serde_json::to_vec(&data) else {return unavailable()};
    let digest = URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256,&bytes));
    let Ok(proof) = app.bound_proof(&subject.to_string(),"identity:issue-device",Some(&digest)) else {return unavailable()};
    let Ok(upstream) = app.client.post(url).bearer_auth(proof).header(header::CONTENT_TYPE,"application/json")
        .body(bytes).send().await else {return unavailable()};
    match upstream.status() {
        StatusCode::CREATED => match upstream.json::<Value>().await {
            Ok(payload) => response(StatusCode::CREATED,payload), Err(_) => unavailable(),
        },
        StatusCode::BAD_REQUEST => failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST"),
        StatusCode::UNAUTHORIZED => failure(StatusCode::UNAUTHORIZED,"DEVICE_ISSUE_DENIED"),
        _ => unavailable(),
    }
}

struct AdministratorMutation {
    account_id: Uuid,
    assigned: bool,
    revision: i64,
    request_id: Uuid,
}

async fn change_administrator(app: &App, subject: Uuid, handle: &str, change: AdministratorMutation) -> Response {
    let Ok(url) = app.identity.join("/internal/v1/identity/accounts/administrators") else { return unavailable() };
    let command = json!({"handle":handle,"accountId":change.account_id,"assigned":change.assigned,
        "revision":change.revision,"requestId":change.request_id});
    let Ok(bytes) = serde_json::to_vec(&command) else { return unavailable(); };
    let digest = URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256,&bytes));
    let Ok(proof) = app.bound_proof(&subject.to_string(),"identity:manage-account-administrators",Some(&digest))
        else { return unavailable(); };
    let Ok(result) = app.client.post(url).bearer_auth(proof).header(header::CONTENT_TYPE,"application/json")
        .body(bytes).send().await else { return unavailable(); };
    let status = result.status();
    match status {
        StatusCode::OK => match result.json::<Value>().await {
            Ok(payload) => response(status,payload),
            Err(_) => unavailable(),
        },
        StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::CONFLICT =>
            failure(status,"ADMINISTRATOR_CHANGE_REJECTED"),
        _ => unavailable(),
    }
}

struct ResetCommand {
    account_id: Uuid,
    token: String,
    request_id: Uuid,
}

#[derive(Deserialize)]
#[serde(rename_all="camelCase")]
struct ResetResult {
    actor_id: Uuid,
    expires_at: DateTime<Utc>,
    retired_subjects: Vec<Uuid>,
}

/// Resets another account's authenticator (PRD 0008). Identity contains the account and issues the reset invitation
/// in one transaction and returns the retired native subjects; this provider then retires their credentials. An exact
/// retry returns the same subjects, so a retirement interrupted after Identity committed completes on retry. Only the
/// invitation expiry reaches the browser.
async fn reset_authenticator(app: &App, subject: Uuid, handle: &str, command: ResetCommand) -> Response {
    let Ok(url) = app.identity.join("/internal/v1/identity/accounts/authenticator-reset") else { return unavailable() };
    let body = json!({"handle":handle,"accountId":command.account_id,"token":command.token,"requestId":command.request_id});
    let Ok(bytes) = serde_json::to_vec(&body) else { return unavailable(); };
    let digest = URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256,&bytes));
    let Ok(proof) = app.bound_proof(&subject.to_string(),"identity:reset-account-authenticator",Some(&digest))
        else { return unavailable(); };
    let Ok(result) = app.client.post(url).bearer_auth(proof).header(header::CONTENT_TYPE,"application/json")
        .body(bytes).send().await else { return unavailable(); };
    let status = result.status();
    match status {
        StatusCode::OK => {
            let Ok(reset) = result.json::<ResetResult>().await else { return unavailable(); };
            // Empty when the account's native sign-in was already disabled by an earlier reset or recovery.
            if reset.retired_subjects.len() > 16 { return unavailable(); }
            match credentials::retire_subjects(&app.db,&reset.retired_subjects,Some(reset.actor_id)).await {
                Ok(()) => response(StatusCode::OK,json!({"expiresAt":reset.expires_at})),
                Err(_) => unavailable(),
            }
        }
        StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::CONFLICT
            | StatusCode::NOT_FOUND => failure(status,"AUTHENTICATOR_RESET_REJECTED"),
        _ => unavailable(),
    }
}

async fn verify_credential_session(app: &App, subject: Uuid, handle: &str) -> Result<(),Response> {
    let Ok(url) = app.identity.join("/internal/v1/identity/sessions/verify-provider") else { return Err(unavailable()) };
    let Ok(proof) = app.proof(&subject.to_string(), "identity:establish") else { return Err(unavailable()) };
    let checked = app.client.post(url).bearer_auth(proof).json(&json!({"handle":handle})).send().await;
    match checked.map(|reply| reply.status()) {
        Ok(StatusCode::NO_CONTENT) => Ok(()),
        Ok(StatusCode::UNAUTHORIZED) => Err(failure(StatusCode::UNAUTHORIZED,"AUTHENTICATION_REQUIRED")),
        _ => Err(unavailable()),
    }
}

fn session_response(session: Session) -> Response {
    let mut res = response(StatusCode::OK,json!({"actorId":session.actor_id,"expiresAt":session.expires_at}));
    let cookie = format!("{COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Lax",session.handle);
    let Ok(cookie) = header::HeaderValue::from_str(&cookie) else { return unavailable() };
    res.headers_mut().insert(header::SET_COOKIE,cookie);
    res
}

async fn login(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<CredentialRequest>,JsonRejection>) -> Response {
    password_flow(app,peer,headers,supplied,PasswordOperation::Login).await
}

async fn recover(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<CredentialRequest>,JsonRejection>) -> Response {
    password_flow(app,peer,headers,supplied,PasswordOperation::Recover).await
}

async fn rotate_recovery(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<CredentialRequest>,JsonRejection>) -> Response {
    password_flow(app,peer,headers,supplied,PasswordOperation::RotateRecovery).await
}

async fn replace_authenticator(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<CredentialRequest>,JsonRejection>) -> Response {
    password_flow(app,peer,headers,supplied,PasswordOperation::ReplaceAuthenticator).await
}

async fn remove_passkeys(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<CredentialRequest>,JsonRejection>) -> Response {
    password_flow(app,peer,headers,supplied,PasswordOperation::RemovePasskeys(None)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct PasskeyRemoval {
    login: String,
    password: String,
    code: String,
    key_id: Uuid,
}

async fn remove_passkey(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<PasskeyRemoval>,JsonRejection>) -> Response {
    let Ok(Json(input)) = supplied else { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST"); };
    let credentials = CredentialRequest {login:input.login,password:input.password,code:input.code};
    password_flow(app,peer,headers,Ok(Json(credentials)),PasswordOperation::RemovePasskeys(Some(input.key_id))).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyInventory { login: String }

async fn list_passkeys(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<PasskeyInventory>,JsonRejection>) -> Response {
    if !app.origin_matches(&headers) { return failure(StatusCode::FORBIDDEN,"ACCESS_DENIED"); }
    let Ok(Json(input)) = supplied else { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST"); };
    if !credentials::valid_login(&input.login) { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST"); }
    let mut handles = session_handles(&headers);
    let denied = || failure(StatusCode::UNAUTHORIZED,"AUTHENTICATION_REQUIRED");
    let (Some(handle),None) = (handles.next(),handles.next()) else { return denied(); };
    if !credentials::valid_recovery(handle) { return denied(); }
    // No password or code is checked here, so it does not count for the account.
    let attempt = match app.attempt(&headers,peer,None,STEP).await {
        Ok(attempt) => attempt,
        Err(refused) => return refused,
    };
    let subject: Result<Option<Uuid>,_> = sqlx::query_scalar("SELECT id FROM local_account WHERE login=$1 AND enabled")
        .bind(input.login).fetch_optional(&app.db).await;
    // Identity is asked about an unknown account too, so that both answers need the same work.
    let Ok(subject) = subject.map(|subject| subject.unwrap_or_else(Uuid::new_v4)) else { return unavailable() };
    if let Err(response) = verify_credential_session(&app,subject,handle).await { return response; }
    attempt.succeeded().await;
    let keys: Result<Vec<(Uuid,Option<DateTime<Utc>>)>,_> = sqlx::query_as(
        "SELECT management_id,enrolled_at FROM passkey_credential WHERE account_id=$1 ORDER BY enrolled_at NULLS FIRST,management_id")
        .bind(subject).fetch_all(&app.db).await;
    match keys {
        Ok(keys) => response(StatusCode::OK,json!({"keys":keys.into_iter().map(|(id,enrolled)|
            json!({"id":id,"enrolledAt":enrolled})).collect::<Vec<_>>()})),
        Err(_) => unavailable(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct ChangePassword {
    login: String,
    password: String,
    code: String,
    new_password: String,
}

async fn change_password(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<ChangePassword>,JsonRejection>) -> Response {
    if !app.origin_matches(&headers) { return failure(StatusCode::FORBIDDEN,"ACCESS_DENIED"); }
    let Ok(Json(body)) = supplied else { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST"); };
    let credentials = CredentialRequest {login:body.login,password:body.password,code:body.code};
    password_flow(app,peer,headers,Ok(Json(credentials)),PasswordOperation::ChangePassword(body.new_password)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct AdministratorRequest {
    login: String,
    password: String,
    code: String,
    account_id: Uuid,
    assigned: bool,
}

async fn administer_role(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<AdministratorRequest>,JsonRejection>) -> Response {
    if !app.origin_matches(&headers) { return failure(StatusCode::FORBIDDEN,"ACCESS_DENIED"); }
    let Ok(Json(body)) = supplied else { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST"); };
    let Some(revision) = headers.get(header::IF_MATCH).and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix('"')).and_then(|value| value.strip_suffix('"'))
        .and_then(|value| value.parse::<i64>().ok()).filter(|value| (1..=9_007_199_254_740_991).contains(value))
        else { return failure(StatusCode::PRECONDITION_REQUIRED,"EXPECTED_REVISION_REQUIRED"); };
    let Some(request_id) = headers.get("idempotency-key").and_then(|value| value.to_str().ok())
        .and_then(|value| Uuid::parse_str(value).ok())
        else { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST"); };
    if headers.get_all(header::IF_MATCH).iter().count()!=1 || headers.get_all("idempotency-key").iter().count()!=1 {
        return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST");
    }
    let credentials = CredentialRequest {login:body.login,password:body.password,code:body.code};
    password_flow(app,peer,headers,Ok(Json(credentials)),PasswordOperation::ManageAdministrator(
        AdministratorMutation {account_id:body.account_id,assigned:body.assigned,revision,request_id})).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct ResetRequest {
    login: String,
    password: String,
    code: String,
    account_id: Uuid,
    token: String,
}

async fn administer_reset(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap,
    supplied: Result<Json<ResetRequest>,JsonRejection>) -> Response {
    if !app.origin_matches(&headers) { return failure(StatusCode::FORBIDDEN,"ACCESS_DENIED"); }
    let Ok(Json(body)) = supplied else { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST"); };
    let Some(request_id) = headers.get("idempotency-key").and_then(|value| value.to_str().ok())
        .and_then(|value| Uuid::parse_str(value).ok())
        else { return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST"); };
    if headers.get_all("idempotency-key").iter().count()!=1 || !credentials::valid_recovery(&body.token) {
        return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST");
    }
    let credentials = CredentialRequest {login:body.login,password:body.password,code:body.code};
    password_flow(app,peer,headers,Ok(Json(credentials)),PasswordOperation::ResetAuthenticator(
        ResetCommand {account_id:body.account_id,token:body.token,request_id})).await
}

fn session_handles(headers: &HeaderMap) -> impl Iterator<Item = &str> + '_ {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';')).filter_map(|part| part.trim().split_once('='))
        .filter(|(name,_)| *name == COOKIE).map(|(_,value)| value)
}

async fn logout(State(app): State<Arc<App>>,ConnectInfo(peer): ConnectInfo<SocketAddr>,headers: HeaderMap) -> Response {
    if !app.origin_matches(&headers) {
        return failure(StatusCode::FORBIDDEN,"ACCESS_DENIED");
    }
    let handles: Vec<_> = session_handles(&headers).take(2).collect();
    if handles.len() > 1 {
        return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST");
    }
    if let Some(handle) = handles.first() {
        if !credentials::valid_recovery(handle) {
            return failure(StatusCode::BAD_REQUEST,"INVALID_REQUEST");
        }
        let _place = match app.place(&headers,peer,STEP).await {
            Ok(place) => place,
            Err(refused) => return refused,
        };
        let Ok(proof) = app.proof(&app.workload,"identity:revoke") else { return unavailable() };
        let Ok(url) = app.identity.join("/internal/v1/identity/sessions/revoke") else { return unavailable() };
        let revoked = app.client.post(url).bearer_auth(proof).json(&json!({"handle":handle})).send().await;
        if !revoked.is_ok_and(|reply| reply.status() == StatusCode::NO_CONTENT) {
            return unavailable();
        }
    }
    let mut res = response(StatusCode::OK,json!({"status":"signed_out"}));
    res.headers_mut().insert(header::SET_COOKIE,
        header::HeaderValue::from_static("__Host-fp_session=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"));
    res
}

async fn ready(State(app): State<Arc<App>>) -> Response {
    match sqlx::query("SELECT id FROM local_account LIMIT 1").execute(&app.db).await {
        Ok(_) => response(StatusCode::OK,json!({"status":"ready"})),
        Err(_) => unavailable(),
    }
}

/// Prepares a connection for its next user when it comes back to the pool, also from a request that gave up at a time
/// limit or because its client went away. It covers two faults of sqlx 0.8.6, which 0.9.1 repairs, and a habit:
/// - A statement that fails after its request gave up leaves its error on the connection. sqlx then closes the
///   connection, which over TLS waits for PostgreSQL to say more and may never end, and the pool counts it as taken for
///   good. When every connection is lost, nothing is answered until a restart (issue 4449). So the error is read here.
/// - A `begin` that is given up leaves its transaction open. The next statement without a transaction of its own runs in
///   it, is answered as done and is never committed (issue 4393). So any open transaction is ended here. The pair does
///   nothing on a sound connection; `ROLLBACK` alone would put a warning into PostgreSQL's log each time. In a failed
///   transaction `BEGIN` is refused, and then only `ROLLBACK` helps.
/// - A connection keeps its buffers at the size of the largest content it has carried. So they shrink here; the last one
///   goes with the ping that the pool sends next.
async fn tidy(connection: &mut sqlx::PgConnection) -> std::result::Result<bool, sqlx::Error> {
    use sqlx::{Connection, Executor};
    let mut result = connection.execute("BEGIN; ROLLBACK").await;
    for _ in 0..3 {
        if !matches!(result, Err(sqlx::Error::Database(_))) { break; }
        result = connection.execute("ROLLBACK").await;
    }
    result?;
    connection.shrink_buffers();
    Ok(true)
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider().install_default()
        .map_err(|_| anyhow::anyhow!("TLS provider already initialized"))?;
    let file = env::var("FP_DATABASE_URL_FILE").context("FP_DATABASE_URL_FILE required")?;
    let url = fs::read_to_string(file).context("cannot read database configuration")?;
    let options = PgConnectOptions::from_str(url.trim()).map_err(|_| anyhow::anyhow!("invalid database configuration"))?
        .ssl_mode(PgSslMode::VerifyFull).options([("statement_timeout","2300"),("lock_timeout","1500")]);
    let db = PgPoolOptions::new().max_connections(limits::PLACES as u32 + 4).acquire_timeout(Duration::from_secs(2))
        .after_release(|connection, _| Box::pin(tidy(connection)))
        .connect_with(options).await.map_err(|_| anyhow::anyhow!("database connection failed"))?;
    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["migrate"] => sqlx::migrate!().run(&db).await?,
        ["operator", rest @ ..] => credentials::operator(&db,&credentials::key(&env::var("FP_TOTP_KEY_FILE")?)?,rest).await?,
        [] | ["serve"] => {
            let origin = https_origin(&env::var("FP_BROWSER_ORIGIN")?)?;
            let webauthn = WebauthnBuilder::new(origin.host_str().context("browser origin host required")?,&origin)?
                .rp_name("FuzzyPeanut").build()?;
            match audit::Delivery::from_env()? {
                Some(delivery) => { tokio::spawn(delivery.run(db.clone())); }
                None => eprintln!("Audit delivery is not configured; credential changes stay recorded until it is."),
            }
            let app = App {
                webauthn,
                db,
                key:credentials::key(&env::var("FP_TOTP_KEY_FILE")?)?,
                dummy:credentials::password_hash(URL_SAFE_NO_PAD.encode(credentials::random::<32>()?))?,
                limits:limits::Limits::new(env::var("FP_GATEWAY_KEY_FILE").ok()
                    .map(|path| Ok::<_,anyhow::Error>(DecodingKey::from_ed_pem(&fs::read(path).context("cannot read the Gateway key")?)?)).transpose()?),
                identity:https_origin(&env::var("FP_IDENTITY_ORIGIN")?)?,
                browser_origin:origin.origin().ascii_serialization(),
                client:Client::builder().tls_built_in_root_certs(false).https_only(true).no_proxy()
                    .add_root_certificate(Certificate::from_pem(&fs::read(env::var("FP_IDENTITY_CA_FILE")?)?)?)
                    .redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(3)).build()?,
                proof_key_id:env::var("FP_PROOF_KEY_ID").ok(),
                proof_key:EncodingKey::from_ed_pem(&fs::read(env::var("FP_PROOF_PRIVATE_KEY_FILE")?)?)?,
                workload:env::var("FP_PROOF_ISSUER")?,
                provider:env::var("FP_PROVIDER_ID")?,
                issuer:env::var("FP_LOCAL_ISSUER")?,
            };
            let router = Router::new()
                .route("/health/live",get(|| async { response(StatusCode::OK,json!({"status":"live"})) }))
                .route("/health/ready",get(ready))
                .route("/api/v1/auth/local/login",post(login))
                .route("/api/v1/auth/local/recover",post(recover))
                .route("/api/v1/auth/local/recovery-codes/rotate",post(rotate_recovery))
                .route("/api/v1/auth/local/authenticator/replace",post(replace_authenticator))
                .route("/api/v1/auth/local/authenticator/replace/confirm",post(authenticator::confirm))
                .route("/api/v1/auth/local/authenticator/replace/cancel",post(authenticator::cancel))
                .route("/api/v1/auth/local/passkeys/remove-all",post(remove_passkeys))
                .route("/api/v1/auth/local/passkeys/list",post(list_passkeys))
                .route("/api/v1/auth/local/passkeys/remove",post(remove_passkey))
                .route("/api/v1/auth/local/devices",post(create_device))
                .route("/api/v1/auth/local/password/change",post(change_password))
                .route("/api/v1/admin/accounts/administrators",post(administer_role))
                .route("/api/v1/admin/accounts/authenticator-reset",post(administer_reset))
                .route("/api/v1/auth/local/enrollment/setup",post(enrollment::setup))
                .route("/api/v1/auth/local/enrollment/finish",post(enrollment::finish))
                .route("/api/v1/auth/local/logout",post(logout))
                .route("/api/v1/auth/local/passkeys/enroll",post(passkeys::begin_enrollment))
                .route("/api/v1/auth/local/passkeys/enroll/finish",post(passkeys::finish_enrollment))
                .route("/api/v1/auth/local/passkeys/begin",post(passkeys::begin_authentication))
                .route("/api/v1/auth/local/passkeys/finish",post(passkeys::finish_authentication))
                .layer(DefaultBodyLimit::max(8192)).with_state(Arc::new(app));
            let addr: SocketAddr = env::var("FP_AUTH_LISTEN").unwrap_or_else(|_| "0.0.0.0:8443".into()).parse()?;
            let tls = RustlsConfig::from_pem_file("/run/fp/tls.crt","/run/fp/tls.key").await?;
            let mut http1 = (*tls.get_inner()).clone();
            http1.alpn_protocols = vec![b"http/1.1".to_vec()];
            tls.reload_from_config(Arc::new(http1));
            limits::connections(axum_server::bind_rustls(addr,tls),limits::IDLE).serve(router.into_make_service_with_connect_info::<SocketAddr>()).await?;
        }
        _ => bail!("usage: fp-auth [serve|migrate|operator COMMAND]"),
    }
    Ok(())
}
