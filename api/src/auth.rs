use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::params;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::db::{self, Db};

/// Name of the session cookie.
const COOKIE_NAME: &str = "session";
/// How long a session (and its cookie) stays valid.
const SESSION_TTL_SECS: i64 = 7 * 24 * 60 * 60; // 7 days

const USERNAME_MIN: usize = 3;
const USERNAME_MAX: usize = 24;
const PASSWORD_MIN: usize = 8;
const PASSWORD_MAX: usize = 128;
const DISPLAY_NAME_MIN: usize = 1;
const DISPLAY_NAME_MAX: usize = 32;
const DESCRIPTION_MAX: usize = 500;
/// Upper bound on how many accounts one `DELETE /api/users` request may block.
const BULK_DELETE_MAX: usize = 100;

#[derive(Deserialize)]
pub struct Credentials {
    username: String,
    password: String,
}

/// Body of `PATCH /api/me` — both fields optional, at least one required.
#[derive(Deserialize)]
pub struct ProfileUpdate {
    display_name: Option<String>,
    description: Option<String>,
}

/// Body of `POST /api/password`.
#[derive(Deserialize)]
pub struct PasswordChange {
    current_password: String,
    new_password: String,
}

/// Body of `DELETE /api/users` — the ids of the accounts to block at once.
#[derive(Deserialize)]
pub struct BulkDelete {
    ids: Vec<i64>,
}

/// A users row as loaded for the authenticated user.
pub(crate) struct SessionUser {
    pub(crate) id: i64,
    pub(crate) username: String,
    pub(crate) display_name: String,
    pub(crate) description: String,
    pub(crate) created_at: i64,
    pub(crate) password_hash: String,
}

/// The authenticated user plus the session token that identified them.
pub(crate) struct Auth {
    pub(crate) user: SessionUser,
    pub(crate) token: String,
}

// ---------------------------------------------------------------- handlers

/// Create an account and log the user in (sets a session cookie).
pub async fn register(State(db): State<Db>, Json(body): Json<Credentials>) -> Response {
    let username = body.username.trim();
    let password = &body.password;

    if !valid_username(username) {
        return error(
            StatusCode::BAD_REQUEST,
            "username must be 3-24 characters (letters, digits, underscore)",
        );
    }
    let pw_len = password.chars().count();
    if pw_len < PASSWORD_MIN {
        return error(
            StatusCode::BAD_REQUEST,
            "password must be at least 8 characters",
        );
    }
    if pw_len > PASSWORD_MAX {
        return error(
            StatusCode::BAD_REQUEST,
            "password must be at most 128 characters",
        );
    }

    let hash = match hash_password(password) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("password hashing failed: {e}");
            return internal_error();
        }
    };

    let conn = db::lock(&db);
    if let Err(e) = conn.execute(
        "INSERT INTO users (username, password_hash, display_name, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![username, hash, username, now_secs()],
    ) {
        if is_unique_violation(&e) {
            return error(StatusCode::CONFLICT, "username is already taken");
        }
        eprintln!("db error: {e}");
        return internal_error();
    }
    let user_id = conn.last_insert_rowid();

    let token = match create_session(&conn, user_id) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };

    let mut res = (
        StatusCode::CREATED,
        Json(json!({ "user": { "id": user_id, "username": username } })),
    )
        .into_response();
    set_cookie(&mut res.headers_mut(), &token, SESSION_TTL_SECS);
    res
}

/// Verify credentials and log the user in (sets a session cookie).
pub async fn login(State(db): State<Db>, Json(body): Json<Credentials>) -> Response {
    let username = body.username.trim();
    let password = &body.password;

    let conn = db::lock(&db);
    let now = now_secs();
    // Opportunistically clean up expired sessions.
    let _ = conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![now]);

    let row = conn.query_row(
        "SELECT id, username, password_hash FROM users WHERE username = ?1",
        params![username],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        },
    );

    let (user_id, stored_name, hash) = match row {
        Ok(v) => v,
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            return error(StatusCode::UNAUTHORIZED, "invalid username or password");
        }
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };

    if !verify_password(password, &hash) {
        return error(StatusCode::UNAUTHORIZED, "invalid username or password");
    }

    let token = match create_session(&conn, user_id) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };

    let mut res = (
        StatusCode::OK,
        Json(json!({ "user": { "id": user_id, "username": stored_name } })),
    )
        .into_response();
    set_cookie(&mut res.headers_mut(), &token, SESSION_TTL_SECS);
    res
}

/// Destroy the current session (if any) and clear the cookie. Always 200.
pub async fn logout(State(db): State<Db>, headers: HeaderMap) -> Response {
    if let Some(token) = read_cookie(&headers) {
        let conn = db::lock(&db);
        if let Err(e) = conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![sha256_hex(token.as_bytes())],
        ) {
            eprintln!("db error: {e}");
        }
    }

    let mut res = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    set_cookie(&mut res.headers_mut(), "", 0);
    res
}

/// Return the currently logged-in user, or 401.
pub async fn me(State(db): State<Db>, headers: HeaderMap) -> Response {
    match require_session(&db, &headers) {
        Ok(auth) => {
            let u = &auth.user;
            (
                StatusCode::OK,
                Json(json!({
                    "user": user_json(u.id, &u.username, &u.display_name, &u.description, u.created_at)
                })),
            )
                .into_response()
        }
        Err(res) => res,
    }
}

/// List all registered users (profile fields only — never password hashes).
/// Requires a logged-in session.
pub async fn list_users(State(db): State<Db>, headers: HeaderMap) -> Response {
    if let Err(res) = require_session(&db, &headers) {
        return res;
    }

    let conn = db::lock(&db);
    let mut stmt = match conn.prepare(
        "SELECT id, username, display_name, description, created_at FROM users ORDER BY id",
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };
    let rows = match stmt.query_map([], profile_from_row) {
        Ok(rows) => rows,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };

    let users: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
    (StatusCode::OK, Json(json!({ "users": users }))).into_response()
}

/// Return one user's profile, or 404. Requires a logged-in session.
pub async fn get_user(State(db): State<Db>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    if let Err(res) = require_session(&db, &headers) {
        return res;
    }

    let conn = db::lock(&db);
    match conn.query_row(
        "SELECT id, username, display_name, description, created_at
           FROM users WHERE id = ?1",
        params![id],
        profile_from_row,
    ) {
        Ok(profile) => (StatusCode::OK, Json(json!({ "user": profile }))).into_response(),
        Err(rusqlite::Error::QueryReturnedNoRows) => error(StatusCode::NOT_FOUND, "user not found"),
        Err(e) => {
            eprintln!("db error: {e}");
            internal_error()
        }
    }
}

/// Update the logged-in user's display name and/or description.
/// The username is deliberately not updatable through this endpoint.
pub async fn update_me(
    State(db): State<Db>,
    headers: HeaderMap,
    Json(body): Json<ProfileUpdate>,
) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };

    let mut display_name = auth.user.display_name.clone();
    let mut description = auth.user.description.clone();

    if let Some(dn) = &body.display_name {
        let dn = dn.trim();
        let len = dn.chars().count();
        if len < DISPLAY_NAME_MIN || len > DISPLAY_NAME_MAX {
            return error(
                StatusCode::BAD_REQUEST,
                "display name must be 1-32 characters",
            );
        }
        display_name = dn.to_string();
    }
    if let Some(desc) = &body.description {
        let desc = desc.trim();
        if desc.chars().count() > DESCRIPTION_MAX {
            return error(
                StatusCode::BAD_REQUEST,
                "description must be at most 500 characters",
            );
        }
        description = desc.to_string();
    }
    if body.display_name.is_none() && body.description.is_none() {
        return error(StatusCode::BAD_REQUEST, "nothing to update");
    }

    let conn = db::lock(&db);
    if let Err(e) = conn.execute(
        "UPDATE users SET display_name = ?1, description = ?2 WHERE id = ?3",
        params![display_name, description, auth.user.id],
    ) {
        eprintln!("db error: {e}");
        return internal_error();
    }

    let profile = user_json(
        auth.user.id,
        &auth.user.username,
        &display_name,
        &description,
        auth.user.created_at,
    );
    (StatusCode::OK, Json(json!({ "user": profile }))).into_response()
}

/// Change the logged-in user's password. The current password is required;
/// every other session is invalidated, the current one stays alive.
pub async fn change_password(
    State(db): State<Db>,
    headers: HeaderMap,
    Json(body): Json<PasswordChange>,
) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };

    if !verify_password(&body.current_password, &auth.user.password_hash) {
        return error(StatusCode::UNAUTHORIZED, "current password is incorrect");
    }

    let pw_len = body.new_password.chars().count();
    if pw_len < PASSWORD_MIN {
        return error(
            StatusCode::BAD_REQUEST,
            "password must be at least 8 characters",
        );
    }
    if pw_len > PASSWORD_MAX {
        return error(
            StatusCode::BAD_REQUEST,
            "password must be at most 128 characters",
        );
    }

    let hash = match hash_password(&body.new_password) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("password hashing failed: {e}");
            return internal_error();
        }
    };

    let conn = db::lock(&db);
    if let Err(e) = conn.execute(
        "UPDATE users SET password_hash = ?1 WHERE id = ?2",
        params![hash, auth.user.id],
    ) {
        eprintln!("db error: {e}");
        return internal_error();
    }
    // Keep the session used for this request, drop all others.
    let _ = conn.execute(
        "DELETE FROM sessions WHERE user_id = ?1 AND token_hash != ?2",
        params![auth.user.id, sha256_hex(auth.token.as_bytes())],
    );

    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

/// Delete (block) a user account. Admin only. The account is removed entirely:
/// its sessions go with it (`ON DELETE CASCADE`) and the username is freed.
/// The blocked user gets no warning — their next request is simply 401.
pub async fn delete_user(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };
    if !is_admin(&auth.user.username) {
        return error(StatusCode::FORBIDDEN, "admin only");
    }

    let conn = db::lock(&db);
    let deleted = match conn.execute("DELETE FROM users WHERE id = ?1", params![id]) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };
    if deleted == 0 {
        return error(StatusCode::NOT_FOUND, "user not found");
    }

    (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
}

/// Block (delete) many accounts at once — admin only. Each id is removed
/// exactly as in `delete_user`: its sessions go with it (`ON DELETE CASCADE`)
/// and its chats and messages cascade away, so the username is freed. Ids that
/// match no account are skipped and reported back in `not_found`.
pub async fn bulk_delete_users(
    State(db): State<Db>,
    headers: HeaderMap,
    Json(body): Json<BulkDelete>,
) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };
    if !is_admin(&auth.user.username) {
        return error(StatusCode::FORBIDDEN, "admin only");
    }

    if body.ids.is_empty() {
        return error(StatusCode::BAD_REQUEST, "no user ids provided");
    }
    if body.ids.len() > BULK_DELETE_MAX {
        return error(StatusCode::BAD_REQUEST, "too many users in one request");
    }
    if body.ids.iter().any(|id| *id <= 0) {
        return error(StatusCode::BAD_REQUEST, "invalid user id");
    }

    // The connection lock is held for the whole loop, so no other request can
    // interleave; a crash mid-way would leave the already-deleted rows gone.
    let conn = db::lock(&db);
    let mut deleted = 0usize;
    let mut not_found = Vec::new();
    for id in &body.ids {
        match conn.execute("DELETE FROM users WHERE id = ?1", params![id]) {
            Ok(0) => not_found.push(*id),
            Ok(_) => deleted += 1,
            Err(e) => {
                eprintln!("db error: {e}");
                return internal_error();
            }
        }
    }

    (
        StatusCode::OK,
        Json(json!({ "ok": true, "deleted": deleted, "not_found": not_found })),
    )
        .into_response()
}

// ----------------------------------------------------------------- helpers

/// The built-in admin account. Security is deliberately not a concern yet:
/// admin is just a normal account with the fixed username `admin`.
const ADMIN_USERNAME: &str = "admin";

fn is_admin(username: &str) -> bool {
    username.eq_ignore_ascii_case(ADMIN_USERNAME)
}

/// Seed the admin account (@admin) if no account with that username exists
/// yet. Called once at startup; `password` comes from ADMIN_PASSWORD. An
/// existing account with that username is left untouched.
pub fn ensure_admin(db: &Db, password: &str) {
    let hash = match hash_password(password) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("admin password hashing failed: {e}");
            return;
        }
    };

    let conn = db::lock(db);
    let existing: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM users WHERE username = ?1",
            params![ADMIN_USERNAME],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if existing > 0 {
        return;
    }

    if let Err(e) = conn.execute(
        "INSERT INTO users (username, password_hash, display_name, created_at)
         VALUES (?1, ?2, ?1, ?3)",
        params![ADMIN_USERNAME, hash, now_secs()],
    ) {
        // A registration may have claimed the name in the meantime — fine.
        if !is_unique_violation(&e) {
            eprintln!("db error: {e}");
        }
    }
}

fn valid_username(username: &str) -> bool {
    let len = username.chars().count();
    len >= USERNAME_MIN
        && len <= USERNAME_MAX
        && username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Serialize a user for API responses. Empty display names (rows created
/// before display names existed) fall back to the username.
fn user_json(
    id: i64,
    username: &str,
    display_name: &str,
    description: &str,
    created_at: i64,
) -> Value {
    json!({
        "id": id,
        "username": username,
        "display_name": if display_name.is_empty() { username } else { display_name },
        "description": description,
        "created_at": created_at
    })
}

/// Map a 5-column profile row (`id, username, display_name, description,
/// created_at`) to its JSON representation.
fn profile_from_row(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    let username: String = r.get(1)?;
    let display_name: String = r.get(2)?;
    let description: String = r.get(3)?;
    Ok(user_json(
        r.get(0)?,
        &username,
        &display_name,
        &description,
        r.get(4)?,
    ))
}

/// Look up the user behind a session token, if the session is still valid.
fn session_user(
    conn: &rusqlite::Connection,
    token: &str,
) -> Result<Option<SessionUser>, rusqlite::Error> {
    match conn.query_row(
        "SELECT u.id, u.username, u.display_name, u.description, u.created_at, u.password_hash
           FROM sessions s
           JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = ?1 AND s.expires_at > ?2",
        params![sha256_hex(token.as_bytes()), now_secs()],
        |r| {
            Ok(SessionUser {
                id: r.get(0)?,
                username: r.get(1)?,
                display_name: r.get(2)?,
                description: r.get(3)?,
                created_at: r.get(4)?,
                password_hash: r.get(5)?,
            })
        },
    ) {
        Ok(user) => Ok(Some(user)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Validate the request cookie and load the session's user.
/// Returns `Err(response)` (401 or 500) when the caller is not logged in.
pub(crate) fn require_session(db: &Db, headers: &HeaderMap) -> Result<Auth, Response> {
    let token = match read_cookie(headers) {
        Some(token) => token,
        None => return Err(error(StatusCode::UNAUTHORIZED, "not logged in")),
    };

    let conn = db::lock(db);
    match session_user(&conn, &token) {
        Ok(Some(user)) => Ok(Auth { user, token }),
        Ok(None) => Err(error(StatusCode::UNAUTHORIZED, "not logged in")),
        Err(e) => {
            eprintln!("db error: {e}");
            Err(internal_error())
        }
    }
}

fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub(crate) fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Create a fresh session row for `user_id` and return the plain-text token
/// that goes into the cookie. Only its SHA-256 hash is stored.
fn create_session(conn: &rusqlite::Connection, user_id: i64) -> Result<String, rusqlite::Error> {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token = hex::encode(bytes);

    let now = now_secs();
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            sha256_hex(token.as_bytes()),
            user_id,
            now,
            now + SESSION_TTL_SECS
        ],
    )?;
    Ok(token)
}

pub(crate) fn is_unique_violation(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(_, Some(msg)) if msg.contains("UNIQUE"))
}

fn set_cookie(headers: &mut HeaderMap, value: &str, max_age: i64) {
    let cookie =
        format!("{COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        headers.insert(header::SET_COOKIE, value);
    }
}

fn read_cookie(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let mut kv = pair.splitn(2, '=');
        let name = kv.next()?.trim();
        let value = kv.next()?.trim();
        if name == COOKIE_NAME && !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

pub(crate) fn error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

pub(crate) fn internal_error() -> Response {
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request};
    use axum::routing::{get, post};
    use serde_json::Value;
    use tower::ServiceExt;

    fn test_app(db: Db) -> Router {
        Router::new()
            .route("/api/register", post(register))
            .route("/api/login", post(login))
            .route("/api/logout", post(logout))
            .route("/api/me", get(me).patch(update_me))
            .route("/api/users", get(list_users).delete(bulk_delete_users))
            .route("/api/users/{id}", get(get_user).delete(delete_user))
            .route("/api/password", post(change_password))
            .with_state(db)
    }

    /// Build a router on the shared `db` and fire one request at it.
    async fn call(
        db: &Db,
        method: Method,
        uri: &str,
        body: Option<Value>,
        cookie: Option<&str>,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        let req = builder
            .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
            .unwrap();
        test_app(db.clone()).oneshot(req).await.unwrap()
    }

    async fn body_json(res: Response) -> Value {
        let bytes = axum::body::to_bytes(res.into_body(), 16 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// The `Set-Cookie` value of a response, as the raw `name=value` pair.
    fn cookie_pair(res: &Response) -> String {
        res.headers()
            .get(header::SET_COOKIE)
            .expect("set-cookie header")
            .to_str()
            .expect("ascii set-cookie")
            .split(';')
            .next()
            .expect("non-empty set-cookie")
            .to_string()
    }

    fn creds(username: &str, password: &str) -> Value {
        json!({ "username": username, "password": password })
    }

    #[tokio::test]
    async fn register_creates_user_and_sets_session_cookie() {
        let db = crate::db::init(":memory:");
        let res = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password123")),
            None,
        )
        .await;

        assert_eq!(res.status(), StatusCode::CREATED);
        let set_cookie = res
            .headers()
            .get(header::SET_COOKIE)
            .expect("set-cookie")
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.starts_with("session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        assert!(set_cookie.contains("Path=/"));
        assert!(set_cookie.contains("Max-Age=604800"));

        let body = body_json(res).await;
        assert_eq!(body["user"]["username"], json!("alice"));
    }

    #[tokio::test]
    async fn register_rejects_duplicate_username() {
        let db = crate::db::init(":memory:");
        let first = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        assert_eq!(first.status(), StatusCode::CREATED);

        let second = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password456")),
            None,
        )
        .await;
        assert_eq!(second.status(), StatusCode::CONFLICT);
        assert_eq!(
            body_json(second).await["error"],
            json!("username is already taken")
        );
    }

    #[tokio::test]
    async fn usernames_are_case_insensitive() {
        let db = crate::db::init(":memory:");
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("Alice", "password123")),
            None,
        )
        .await;

        let dup = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password456")),
            None,
        )
        .await;
        assert_eq!(dup.status(), StatusCode::CONFLICT);

        let login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("aLiCe", "password123")),
            None,
        )
        .await;
        assert_eq!(login.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn register_validates_input() {
        let db = crate::db::init(":memory:");

        let short_name = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("ab", "password123")),
            None,
        )
        .await;
        assert_eq!(short_name.status(), StatusCode::BAD_REQUEST);

        let bad_chars = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("has space!", "password123")),
            None,
        )
        .await;
        assert_eq!(bad_chars.status(), StatusCode::BAD_REQUEST);

        let short_pw = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("valid_user", "short")),
            None,
        )
        .await;
        assert_eq!(short_pw.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn password_is_stored_as_argon2_hash() {
        let db = crate::db::init(":memory:");
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("carol", "password123")),
            None,
        )
        .await;

        let conn = db::lock(&db);
        let hash: String = conn
            .query_row(
                "SELECT password_hash FROM users WHERE username = 'carol'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(hash.starts_with("$argon2"));
        assert!(!hash.contains("password123"));
    }

    #[tokio::test]
    async fn login_and_session_lifecycle() {
        let db = crate::db::init(":memory:");
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("dave", "password123")),
            None,
        )
        .await;

        // anonymous
        let anon = call(&db, Method::GET, "/api/me", None, None).await;
        assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

        // login
        let login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("dave", "password123")),
            None,
        )
        .await;
        assert_eq!(login.status(), StatusCode::OK);
        let cookie = cookie_pair(&login);

        // me with cookie
        let me = call(&db, Method::GET, "/api/me", None, Some(&cookie)).await;
        assert_eq!(me.status(), StatusCode::OK);
        assert_eq!(body_json(me).await["user"]["username"], json!("dave"));

        // logout clears the cookie and the session
        let out = call(&db, Method::POST, "/api/logout", None, Some(&cookie)).await;
        assert_eq!(out.status(), StatusCode::OK);
        assert!(
            out.headers()
                .get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );

        let me_after = call(&db, Method::GET, "/api/me", None, Some(&cookie)).await;
        assert_eq!(me_after.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn login_failures_share_one_message() {
        let db = crate::db::init(":memory:");
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("erin", "password123")),
            None,
        )
        .await;

        let wrong_pw = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("erin", "wrongpassword")),
            None,
        )
        .await;
        let no_user = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("nobody", "password123")),
            None,
        )
        .await;

        assert_eq!(wrong_pw.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(no_user.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_json(wrong_pw).await["error"],
            body_json(no_user).await["error"]
        );
    }

    #[tokio::test]
    async fn expired_session_is_rejected() {
        let db = crate::db::init(":memory:");
        {
            let conn = db::lock(&db);
            conn.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES ('frank', 'x', ?1)",
                params![1i64],
            )
            .unwrap();
            let user_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
                 VALUES ('deadbeef', ?1, 1, 2)",
                params![user_id],
            )
            .unwrap();
        }

        let res = call(&db, Method::GET, "/api/me", None, Some("session=deadbeef")).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn users_list_requires_auth_and_hides_passwords() {
        let db = crate::db::init(":memory:");
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("bob", "password123")),
            None,
        )
        .await;

        let anon = call(&db, Method::GET, "/api/users", None, None).await;
        assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

        let login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let cookie = cookie_pair(&login);
        let list = call(&db, Method::GET, "/api/users", None, Some(&cookie)).await;
        assert_eq!(list.status(), StatusCode::OK);

        let users = body_json(list).await["users"].as_array().unwrap().clone();
        assert_eq!(users.len(), 2);
        for u in &users {
            assert!(u.get("password_hash").is_none());
            assert!(u["display_name"].is_string());
            assert!(u["created_at"].is_number());
        }
    }

    #[tokio::test]
    async fn get_user_profile_and_404() {
        let db = crate::db::init(":memory:");
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let bob = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("bob", "password123")),
            None,
        )
        .await;
        let bob_id = body_json(bob).await["user"]["id"].as_i64().unwrap();

        let login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let cookie = cookie_pair(&login);

        let anon = call(
            &db,
            Method::GET,
            &format!("/api/users/{bob_id}"),
            None,
            None,
        )
        .await;
        assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

        let profile = call(
            &db,
            Method::GET,
            &format!("/api/users/{bob_id}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(profile.status(), StatusCode::OK);
        let body = body_json(profile).await;
        assert_eq!(body["user"]["username"], json!("bob"));
        // fresh registrations default the display name to the username
        assert_eq!(body["user"]["display_name"], json!("bob"));

        let missing = call(&db, Method::GET, "/api/users/999", None, Some(&cookie)).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn update_display_name_and_description() {
        let db = crate::db::init(":memory:");
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let cookie = cookie_pair(&login);

        let update = call(
            &db,
            Method::PATCH,
            "/api/me",
            Some(json!({ "display_name": "Alice A.", "description": "hi there" })),
            Some(&cookie),
        )
        .await;
        assert_eq!(update.status(), StatusCode::OK);
        let body = body_json(update).await;
        assert_eq!(body["user"]["display_name"], json!("Alice A."));
        assert_eq!(body["user"]["description"], json!("hi there"));
        assert_eq!(body["user"]["username"], json!("alice")); // username untouched

        // the change is visible through /api/me
        let me = call(&db, Method::GET, "/api/me", None, Some(&cookie)).await;
        let me_body = body_json(me).await;
        assert_eq!(me_body["user"]["display_name"], json!("Alice A."));
        assert_eq!(me_body["user"]["description"], json!("hi there"));
    }

    #[tokio::test]
    async fn update_profile_validation() {
        let db = crate::db::init(":memory:");
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let cookie = cookie_pair(&login);

        // blank display name
        let blank = call(
            &db,
            Method::PATCH,
            "/api/me",
            Some(json!({ "display_name": "   " })),
            Some(&cookie),
        )
        .await;
        assert_eq!(blank.status(), StatusCode::BAD_REQUEST);

        // overlong description
        let long_desc = "x".repeat(501);
        let long = call(
            &db,
            Method::PATCH,
            "/api/me",
            Some(json!({ "description": long_desc })),
            Some(&cookie),
        )
        .await;
        assert_eq!(long.status(), StatusCode::BAD_REQUEST);

        // empty body
        let nothing = call(
            &db,
            Method::PATCH,
            "/api/me",
            Some(json!({})),
            Some(&cookie),
        )
        .await;
        assert_eq!(nothing.status(), StatusCode::BAD_REQUEST);

        // anonymous
        let anon = call(
            &db,
            Method::PATCH,
            "/api/me",
            Some(json!({ "display_name": "x" })),
            None,
        )
        .await;
        assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn change_password_lifecycle() {
        let db = crate::db::init(":memory:");
        call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password123")),
            None,
        )
        .await;

        // two independent sessions
        let login1 = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let cookie1 = cookie_pair(&login1);
        let login2 = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let cookie2 = cookie_pair(&login2);

        // wrong current password
        let wrong = call(
            &db,
            Method::POST,
            "/api/password",
            Some(json!({ "current_password": "nope", "new_password": "newpassword123" })),
            Some(&cookie1),
        )
        .await;
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        // too-short new password
        let short = call(
            &db,
            Method::POST,
            "/api/password",
            Some(json!({ "current_password": "password123", "new_password": "short" })),
            Some(&cookie1),
        )
        .await;
        assert_eq!(short.status(), StatusCode::BAD_REQUEST);

        let ok = call(
            &db,
            Method::POST,
            "/api/password",
            Some(json!({ "current_password": "password123", "new_password": "newpassword123" })),
            Some(&cookie1),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);

        // the current session survives, the other one is gone
        let me1 = call(&db, Method::GET, "/api/me", None, Some(&cookie1)).await;
        assert_eq!(me1.status(), StatusCode::OK);
        let me2 = call(&db, Method::GET, "/api/me", None, Some(&cookie2)).await;
        assert_eq!(me2.status(), StatusCode::UNAUTHORIZED);

        // old password rejected, new one accepted
        let old = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        assert_eq!(old.status(), StatusCode::UNAUTHORIZED);
        let fresh = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "newpassword123")),
            None,
        )
        .await;
        assert_eq!(fresh.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn empty_display_name_falls_back_to_username() {
        // simulates a row created before display names existed (migration)
        let db = crate::db::init(":memory:");
        {
            let conn = db::lock(&db);
            conn.execute(
                "INSERT INTO users (username, password_hash, created_at) VALUES ('olduser', 'x', 1)",
                [],
            )
            .unwrap();
            let user_id = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at)
                 VALUES (?1, ?2, 1, ?3)",
                params![sha256_hex(b"tok"), user_id, now_secs() + 3600],
            )
            .unwrap();
        }

        let res = call(&db, Method::GET, "/api/me", None, Some("session=tok")).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            body_json(res).await["user"]["display_name"],
            json!("olduser")
        );
    }

    #[tokio::test]
    async fn ensure_admin_seeds_once_and_keeps_existing_account() {
        let db = crate::db::init(":memory:");
        ensure_admin(&db, "adminpass123");
        // a second run must not touch the existing account
        ensure_admin(&db, "otherpass456");

        let login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("admin", "adminpass123")),
            None,
        )
        .await;
        assert_eq!(login.status(), StatusCode::OK);
        let cookie = cookie_pair(&login);

        // @admin is listed like any other user and has a normal profile
        let list = call(&db, Method::GET, "/api/users", None, Some(&cookie)).await;
        let users = body_json(list).await["users"].as_array().unwrap().clone();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["username"], json!("admin"));
        assert_eq!(users[0]["display_name"], json!("admin"));

        // and can change their password like anyone else
        let pw = call(
            &db,
            Method::POST,
            "/api/password",
            Some(json!({
                "current_password": "adminpass123",
                "new_password": "newadminpass123"
            })),
            Some(&cookie),
        )
        .await;
        assert_eq!(pw.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn delete_user_requires_admin() {
        let db = crate::db::init(":memory:");
        let alice = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let alice_id = body_json(alice).await["user"]["id"].as_i64().unwrap();
        ensure_admin(&db, "adminpass123");

        // anonymous callers are rejected
        let anon = call(
            &db,
            Method::DELETE,
            &format!("/api/users/{alice_id}"),
            None,
            None,
        )
        .await;
        assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

        // logged-in non-admins are forbidden
        let login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let cookie = cookie_pair(&login);
        let forbidden = call(
            &db,
            Method::DELETE,
            &format!("/api/users/{alice_id}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_json(forbidden).await["error"], json!("admin only"));

        // the user is untouched
        let still = call(
            &db,
            Method::GET,
            &format!("/api/users/{alice_id}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(still.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn admin_delete_removes_account_frees_username_and_sessions() {
        let db = crate::db::init(":memory:");
        ensure_admin(&db, "adminpass123");

        let admin_login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("admin", "adminpass123")),
            None,
        )
        .await;
        assert_eq!(admin_login.status(), StatusCode::OK);
        let admin_cookie = cookie_pair(&admin_login);

        let bob = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("bob", "password123")),
            None,
        )
        .await;
        let bob_id = body_json(bob).await["user"]["id"].as_i64().unwrap();
        let bob_login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("bob", "password123")),
            None,
        )
        .await;
        let bob_cookie = cookie_pair(&bob_login);

        // the admin blocks bob
        let del = call(
            &db,
            Method::DELETE,
            &format!("/api/users/{bob_id}"),
            None,
            Some(&admin_cookie),
        )
        .await;
        assert_eq!(del.status(), StatusCode::OK);

        // bob's sessions are gone — no warning, just logged out
        let me = call(&db, Method::GET, "/api/me", None, Some(&bob_cookie)).await;
        assert_eq!(me.status(), StatusCode::UNAUTHORIZED);

        // bob's profile is gone
        let profile = call(
            &db,
            Method::GET,
            &format!("/api/users/{bob_id}"),
            None,
            Some(&admin_cookie),
        )
        .await;
        assert_eq!(profile.status(), StatusCode::NOT_FOUND);

        // bob is no longer in the user list; only the admin remains
        let list = call(&db, Method::GET, "/api/users", None, Some(&admin_cookie)).await;
        let users = body_json(list).await["users"].as_array().unwrap().clone();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["username"], json!("admin"));

        // the username is free again
        let reregister = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("bob", "password456")),
            None,
        )
        .await;
        assert_eq!(reregister.status(), StatusCode::CREATED);

        // deleting a missing user is a 404
        let missing = call(
            &db,
            Method::DELETE,
            "/api/users/999",
            None,
            Some(&admin_cookie),
        )
        .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn bulk_delete_requires_admin() {
        let db = crate::db::init(":memory:");
        let alice = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let alice_id = body_json(alice).await["user"]["id"].as_i64().unwrap();
        ensure_admin(&db, "adminpass123");

        // anonymous callers are rejected
        let anon = call(
            &db,
            Method::DELETE,
            "/api/users",
            Some(json!({ "ids": [alice_id] })),
            None,
        )
        .await;
        assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

        // logged-in non-admins are forbidden
        let login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("alice", "password123")),
            None,
        )
        .await;
        let cookie = cookie_pair(&login);
        let forbidden = call(
            &db,
            Method::DELETE,
            "/api/users",
            Some(json!({ "ids": [alice_id] })),
            Some(&cookie),
        )
        .await;
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert_eq!(body_json(forbidden).await["error"], json!("admin only"));

        // the user is untouched
        let still = call(
            &db,
            Method::GET,
            &format!("/api/users/{alice_id}"),
            None,
            Some(&cookie),
        )
        .await;
        assert_eq!(still.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn admin_bulk_delete_blocks_multiple_accounts() {
        let db = crate::db::init(":memory:");
        ensure_admin(&db, "adminpass123");

        let admin_login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("admin", "adminpass123")),
            None,
        )
        .await;
        let admin_cookie = cookie_pair(&admin_login);

        let bob = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("bob", "password123")),
            None,
        )
        .await;
        let bob_id = body_json(bob).await["user"]["id"].as_i64().unwrap();
        let bob_login = call(
            &db,
            Method::POST,
            "/api/login",
            Some(creds("bob", "password123")),
            None,
        )
        .await;
        let bob_cookie = cookie_pair(&bob_login);

        let carol = call(
            &db,
            Method::POST,
            "/api/register",
            Some(creds("carol", "password123")),
            None,
        )
        .await;
        let carol_id = body_json(carol).await["user"]["id"].as_i64().unwrap();

        // block bob and carol (plus a missing id) in one request
        let bulk = call(
            &db,
            Method::DELETE,
            "/api/users",
            Some(json!({ "ids": [bob_id, carol_id, 999] })),
            Some(&admin_cookie),
        )
        .await;
        assert_eq!(bulk.status(), StatusCode::OK);
        let bulk_body = body_json(bulk).await;
        assert_eq!(bulk_body["ok"], json!(true));
        assert_eq!(bulk_body["deleted"], json!(2));
        assert_eq!(bulk_body["not_found"], json!([999]));

        // bob's sessions are gone — no warning, just logged out
        let me = call(&db, Method::GET, "/api/me", None, Some(&bob_cookie)).await;
        assert_eq!(me.status(), StatusCode::UNAUTHORIZED);

        // the blocked profiles are gone
        let bob_profile = call(
            &db,
            Method::GET,
            &format!("/api/users/{bob_id}"),
            None,
            Some(&admin_cookie),
        )
        .await;
        assert_eq!(bob_profile.status(), StatusCode::NOT_FOUND);
        let carol_profile = call(
            &db,
            Method::GET,
            &format!("/api/users/{carol_id}"),
            None,
            Some(&admin_cookie),
        )
        .await;
        assert_eq!(carol_profile.status(), StatusCode::NOT_FOUND);

        // only the admin remains
        let list = call(&db, Method::GET, "/api/users", None, Some(&admin_cookie)).await;
        let users = body_json(list).await["users"].as_array().unwrap().clone();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["username"], json!("admin"));

        // the usernames are free again
        for name in ["bob", "carol"] {
            let reregister = call(
                &db,
                Method::POST,
                "/api/register",
                Some(creds(name, "password456")),
                None,
            )
            .await;
            assert_eq!(reregister.status(), StatusCode::CREATED);
        }

        // an empty id list is a 400
        let empty = call(
            &db,
            Method::DELETE,
            "/api/users",
            Some(json!({ "ids": [] })),
            Some(&admin_cookie),
        )
        .await;
        assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
    }
}
