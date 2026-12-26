//! 1v1 plain-text chats between users.
//!
//! A chat is an unordered pair of users stored as `(user_a, user_b)` with
//! `user_a < user_b`, so a pair is unique regardless of who started it.
//! Every message belongs to one chat and is visible to both participants —
//! history is stored per chat, unencrypted, and lives on as long as both
//! accounts exist (blocking a user cascades their chats and messages away).
//!
//! Each message also carries a read status: `read_at` is NULL (sent) until
//! the recipient loads the chat history, which marks the sender's messages
//! as read. `GET /api/chats/{id}/messages` therefore has the side effect of
//! reading the viewer's unread incoming messages.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rusqlite::{OptionalExtension as _, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{error, internal_error, is_unique_violation, now_secs, require_session};
use crate::db::{self, Db};

/// Body of `POST /api/chats` — open (or fetch) the 1v1 chat with this user.
#[derive(Deserialize)]
pub struct ChatWith {
    user_id: i64,
}

/// Body of `POST /api/chats/{id}/messages` — plain text content.
#[derive(Deserialize)]
pub struct MessageNew {
    content: String,
}

const MESSAGE_MAX: usize = 2000;

// ---------------------------------------------------------------- handlers

/// List every chat of the logged-in user, newest activity first. Each entry
/// carries the counterpart's profile, a last-message preview, and the number
/// of unread incoming messages (`unread_count`).
pub async fn list_chats(State(db): State<Db>, headers: HeaderMap) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };
    let me = auth.user.id;

    let conn = db::lock(&db);
    let mut stmt = match conn.prepare(
        "SELECT c.id, c.created_at, u.id, u.username, u.display_name,
                m.content, m.created_at, m.sender_id, m.read_at,
                (SELECT COUNT(*) FROM messages
                  WHERE chat_id = c.id AND sender_id != ?1 AND read_at IS NULL)
           FROM chats c
           JOIN users u ON u.id = CASE WHEN c.user_a = ?1 THEN c.user_b ELSE c.user_a END
           LEFT JOIN messages m
                 ON m.id = (SELECT id FROM messages WHERE chat_id = c.id
                             ORDER BY id DESC LIMIT 1)
          WHERE c.user_a = ?1 OR c.user_b = ?1
          ORDER BY COALESCE(m.created_at, c.created_at) DESC, c.id DESC",
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };

    let rows = match stmt.query_map(params![me], |r| {
        let username: String = r.get(3)?;
        let display_name: String = r.get(4)?;
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "created_at": r.get::<_, i64>(1)?,
            "user": {
                "id": r.get::<_, i64>(2)?,
                "username": username,
                "display_name": if display_name.is_empty() { &username } else { &display_name }
            },
            "last_message": match r.get::<_, Option<String>>(5)? {
                Some(content) => json!({
                    "content": content,
                    "created_at": r.get::<_, i64>(6)?,
                    "sender_id": r.get::<_, i64>(7)?,
                    "read_at": r.get::<_, Option<i64>>(8)?
                }),
                None => Value::Null
            },
            "unread_count": r.get::<_, i64>(9)?
        }))
    }) {
        Ok(rows) => rows,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };

    let chats: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
    (StatusCode::OK, Json(json!({ "chats": chats }))).into_response()
}

/// Total unread incoming messages across all of the viewer's chats — the
/// counterpart's messages that have not been read yet (`read_at IS NULL`).
/// Drives the "you have X new messages!" notification on the home page.
pub async fn unread_count(State(db): State<Db>, headers: HeaderMap) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };

    let conn = db::lock(&db);
    let count: i64 = match conn.query_row(
        "SELECT COUNT(*)
           FROM messages m
           JOIN chats c ON c.id = m.chat_id
          WHERE (c.user_a = ?1 OR c.user_b = ?1)
            AND m.sender_id != ?1
            AND m.read_at IS NULL",
        params![auth.user.id],
        |r| r.get(0),
    ) {
        Ok(count) => count,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };
    (StatusCode::OK, Json(json!({ "count": count }))).into_response()
}

/// Get or create the 1v1 chat between the logged-in user and `user_id`.
/// Idempotent: calling it twice returns the same chat. Always 200.
pub async fn create_chat(
    State(db): State<Db>,
    headers: HeaderMap,
    Json(body): Json<ChatWith>,
) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };
    let me = auth.user.id;
    let other = body.user_id;

    if other == me {
        return error(StatusCode::BAD_REQUEST, "you cannot chat with yourself");
    }

    let conn = db::lock(&db);

    // The counterpart must exist.
    let exists: i64 = match conn.query_row(
        "SELECT COUNT(*) FROM users WHERE id = ?1",
        params![other],
        |r| r.get(0),
    ) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };
    if exists == 0 {
        return error(StatusCode::NOT_FOUND, "user not found");
    }

    // Normalize the pair so (me, other) and (other, me) share one row.
    let (a, b) = if me < other { (me, other) } else { (other, me) };

    let chat_id = match find_chat(&conn, a, b) {
        Ok(Some(id)) => id,
        Ok(None) => match conn.execute(
            "INSERT INTO chats (user_a, user_b, created_at) VALUES (?1, ?2, ?3)",
            params![a, b, now_secs()],
        ) {
            Ok(_) => conn.last_insert_rowid(),
            Err(e) => {
                // A concurrent request may have created it a moment ago.
                if is_unique_violation(&e) {
                    match find_chat(&conn, a, b) {
                        Ok(Some(id)) => id,
                        _ => {
                            eprintln!("db error: {e}");
                            return internal_error();
                        }
                    }
                } else {
                    eprintln!("db error: {e}");
                    return internal_error();
                }
            }
        },
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };

    let chat = match chat_json(&conn, chat_id, me) {
        Ok(Some(chat)) => chat,
        Ok(None) => {
            eprintln!("chat {chat_id} vanished right after creation");
            return internal_error();
        }
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };
    (StatusCode::OK, Json(json!({ "chat": chat }))).into_response()
}

/// Return one chat of the logged-in user (counterpart profile only), or 404.
pub async fn get_chat(State(db): State<Db>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };

    let conn = db::lock(&db);
    match chat_json(&conn, id, auth.user.id) {
        Ok(Some(chat)) => (StatusCode::OK, Json(json!({ "chat": chat }))).into_response(),
        Ok(None) => error(StatusCode::NOT_FOUND, "chat not found"),
        Err(e) => {
            eprintln!("db error: {e}");
            internal_error()
        }
    }
}

/// Full message history of a chat, oldest first. Participants only — anyone
/// else gets 404, same as for a chat that does not exist.
///
/// Fetching the history also counts as reading it: the viewer's unread
/// incoming messages are marked read (`read_at` set) before the rows are
/// returned, so the sender's next poll shows them as read.
pub async fn get_messages(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };

    let conn = db::lock(&db);
    if !is_member(&conn, id, auth.user.id) {
        return error(StatusCode::NOT_FOUND, "chat not found");
    }

    // Loading the history marks the counterpart's unread messages as read.
    // The viewer's own messages are never touched by this update.
    if let Err(e) = conn.execute(
        "UPDATE messages SET read_at = ?1
          WHERE chat_id = ?2 AND sender_id != ?3 AND read_at IS NULL",
        params![now_secs(), id, auth.user.id],
    ) {
        eprintln!("db error: {e}");
        return internal_error();
    }

    let mut stmt = match conn.prepare(
        "SELECT id, sender_id, content, created_at, read_at
           FROM messages WHERE chat_id = ?1 ORDER BY id",
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };
    let rows = match stmt.query_map(params![id], |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "sender_id": r.get::<_, i64>(1)?,
            "content": r.get::<_, String>(2)?,
            "created_at": r.get::<_, i64>(3)?,
            "read_at": r.get::<_, Option<i64>>(4)?
        }))
    }) {
        Ok(rows) => rows,
        Err(e) => {
            eprintln!("db error: {e}");
            return internal_error();
        }
    };

    let messages: Vec<Value> = rows.filter_map(|r| r.ok()).collect();
    (StatusCode::OK, Json(json!({ "messages": messages }))).into_response()
}

/// Send one plain-text message into a chat. Participants only.
pub async fn send_message(
    State(db): State<Db>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<MessageNew>,
) -> Response {
    let auth = match require_session(&db, &headers) {
        Ok(auth) => auth,
        Err(res) => return res,
    };

    let content = body.content.trim();
    let len = content.chars().count();
    if len == 0 {
        return error(StatusCode::BAD_REQUEST, "message is empty");
    }
    if len > MESSAGE_MAX {
        return error(
            StatusCode::BAD_REQUEST,
            "message must be at most 2000 characters",
        );
    }

    let conn = db::lock(&db);
    if !is_member(&conn, id, auth.user.id) {
        return error(StatusCode::NOT_FOUND, "chat not found");
    }

    let now = now_secs();
    if let Err(e) = conn.execute(
        "INSERT INTO messages (chat_id, sender_id, content, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![id, auth.user.id, content, now],
    ) {
        eprintln!("db error: {e}");
        return internal_error();
    }

    (
        StatusCode::CREATED,
        Json(json!({
            "message": {
                "id": conn.last_insert_rowid(),
                "sender_id": auth.user.id,
                "content": content,
                "created_at": now,
                "read_at": null
            }
        })),
    )
        .into_response()
}

// ----------------------------------------------------------------- helpers

/// Does `user_id` participate in chat `chat_id`?
fn is_member(conn: &rusqlite::Connection, chat_id: i64, user_id: i64) -> bool {
    conn.query_row(
        "SELECT COUNT(*) FROM chats WHERE id = ?1 AND (user_a = ?2 OR user_b = ?2)",
        params![chat_id, user_id],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n > 0)
    .unwrap_or(false)
}

/// The chat row for the pair `(a, b)`, if it exists.
fn find_chat(conn: &rusqlite::Connection, a: i64, b: i64) -> Result<Option<i64>, rusqlite::Error> {
    conn.query_row(
        "SELECT id FROM chats WHERE user_a = ?1 AND user_b = ?2",
        params![a, b],
        |r| r.get(0),
    )
    .optional()
}

/// One chat as seen by `viewer`: id, creation time, and the counterpart's
/// profile. `Ok(None)` when the chat does not exist or `viewer` is not in it.
fn chat_json(
    conn: &rusqlite::Connection,
    chat_id: i64,
    viewer: i64,
) -> Result<Option<Value>, rusqlite::Error> {
    conn.query_row(
        "SELECT c.id, c.created_at, u.id, u.username, u.display_name
           FROM chats c
           JOIN users u ON u.id = CASE WHEN c.user_a = ?2 THEN c.user_b ELSE c.user_a END
          WHERE c.id = ?1 AND (c.user_a = ?2 OR c.user_b = ?2)",
        params![chat_id, viewer],
        |r| {
            let username: String = r.get(3)?;
            let display_name: String = r.get(4)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "created_at": r.get::<_, i64>(1)?,
                "user": {
                    "id": r.get::<_, i64>(2)?,
                    "username": username,
                    "display_name": if display_name.is_empty() { &username } else { &display_name }
                }
            }))
        },
    )
    .optional()
}

// ------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::header;
    use axum::http::{Method, Request};
    use axum::routing::{get, post};
    use tower::ServiceExt;

    fn test_app(db: Db) -> Router {
        Router::new()
            .route("/api/register", post(crate::auth::register))
            .route("/api/login", post(crate::auth::login))
            .route("/api/chats", get(list_chats).post(create_chat))
            .route("/api/chats/unread", get(unread_count))
            .route("/api/chats/{id}", get(get_chat))
            .route(
                "/api/chats/{id}/messages",
                get(get_messages).post(send_message),
            )
            .with_state(db)
    }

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

    /// Register a user; returns `(id, session cookie)`.
    async fn register_user(db: &Db, username: &str) -> (i64, String) {
        let res = call(
            db,
            Method::POST,
            "/api/register",
            Some(json!({ "username": username, "password": "password123" })),
            None,
        )
        .await;
        assert_eq!(res.status(), StatusCode::CREATED);
        let cookie = cookie_pair(&res);
        let body = body_json(res).await;
        (body["user"]["id"].as_i64().unwrap(), cookie)
    }

    /// Log in an existing user; returns `(id, session cookie)`.
    async fn login_user(db: &Db, username: &str) -> (i64, String) {
        let res = call(
            db,
            Method::POST,
            "/api/login",
            Some(json!({ "username": username, "password": "password123" })),
            None,
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let cookie = cookie_pair(&res);
        let body = body_json(res).await;
        (body["user"]["id"].as_i64().unwrap(), cookie)
    }

    /// Open (get-or-create) the chat between the cookie's user and `other_id`;
    /// returns the full response body.
    async fn open_chat(db: &Db, cookie: &str, other_id: i64) -> Value {
        let res = call(
            db,
            Method::POST,
            "/api/chats",
            Some(json!({ "user_id": other_id })),
            Some(cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        body_json(res).await
    }

    #[tokio::test]
    async fn chat_endpoints_require_auth() {
        let db = crate::db::init(":memory:");
        let res = call(&db, Method::GET, "/api/chats", None, None).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = call(
            &db,
            Method::POST,
            "/api/chats",
            Some(json!({ "user_id": 1 })),
            None,
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = call(&db, Method::GET, "/api/chats/1", None, None).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = call(&db, Method::GET, "/api/chats/1/messages", None, None).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = call(
            &db,
            Method::POST,
            "/api/chats/1/messages",
            Some(json!({ "content": "hi" })),
            None,
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        let res = call(&db, Method::GET, "/api/chats/unread", None, None).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn create_chat_is_idempotent_and_shows_counterpart() {
        let db = crate::db::init(":memory:");
        let (alice, alice_cookie) = register_user(&db, "alice").await;
        let (bob, bob_cookie) = register_user(&db, "bob").await;

        let first = open_chat(&db, &alice_cookie, bob).await;
        assert_eq!(first["chat"]["user"]["username"], json!("bob"));
        let chat_id = first["chat"]["id"].as_i64().unwrap();

        let second = open_chat(&db, &alice_cookie, bob).await;
        assert_eq!(second["chat"]["id"], json!(chat_id));

        // Bob opens the same chat from his side — same row, alice as counterpart.
        let res = call(
            &db,
            Method::POST,
            "/api/chats",
            Some(json!({ "user_id": alice })),
            Some(&bob_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["chat"]["id"], json!(chat_id));
        assert_eq!(body["chat"]["user"]["username"], json!("alice"));
    }

    #[tokio::test]
    async fn create_chat_rejects_self_and_unknown_users() {
        let db = crate::db::init(":memory:");
        let (alice, alice_cookie) = register_user(&db, "alice").await;

        let res = call(
            &db,
            Method::POST,
            "/api/chats",
            Some(json!({ "user_id": alice })),
            Some(&alice_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let res = call(
            &db,
            Method::POST,
            "/api/chats",
            Some(json!({ "user_id": 9999 })),
            Some(&alice_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn history_is_shared_and_private_to_participants() {
        let db = crate::db::init(":memory:");
        let (alice, alice_cookie) = register_user(&db, "alice").await;
        let (bob, bob_cookie) = register_user(&db, "bob").await;
        let (_carol, carol_cookie) = register_user(&db, "carol").await;

        let chat_id = open_chat(&db, &alice_cookie, bob).await["chat"]["id"]
            .as_i64()
            .unwrap();
        let uri = format!("/api/chats/{chat_id}/messages");

        let res = call(
            &db,
            Method::POST,
            &uri,
            Some(json!({ "content": "hello bob" })),
            Some(&alice_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::CREATED);

        // Both participants see the same history.
        let res = call(&db, Method::GET, &uri, None, Some(&alice_cookie)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let alice_view = body_json(res).await;
        assert_eq!(alice_view["messages"].as_array().unwrap().len(), 1);
        assert_eq!(alice_view["messages"][0]["content"], json!("hello bob"));
        assert_eq!(alice_view["messages"][0]["sender_id"], json!(alice));

        let res = call(&db, Method::GET, &uri, None, Some(&bob_cookie)).await;
        let bob_view = body_json(res).await;
        assert_eq!(bob_view["messages"].as_array().unwrap().len(), 1);
        assert_eq!(bob_view["messages"][0]["content"], json!("hello bob"));

        // A stranger gets 404, exactly as for a nonexistent chat.
        let res = call(&db, Method::GET, &uri, None, Some(&carol_cookie)).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let res = call(
            &db,
            Method::GET,
            "/api/chats/9999/messages",
            None,
            Some(&carol_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn message_content_is_validated_and_stored_verbatim() {
        let db = crate::db::init(":memory:");
        let (_alice, alice_cookie) = register_user(&db, "alice").await;
        let (bob, _bob_cookie) = register_user(&db, "bob").await;
        let chat_id = open_chat(&db, &alice_cookie, bob).await["chat"]["id"]
            .as_i64()
            .unwrap();
        let uri = format!("/api/chats/{chat_id}/messages");

        for bad in ["", "   ", "\n\t "] {
            let res = call(
                &db,
                Method::POST,
                &uri,
                Some(json!({ "content": bad })),
                Some(&alice_cookie),
            )
            .await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "accepted {bad:?}");
        }

        let long = "x".repeat(2001);
        let res = call(
            &db,
            Method::POST,
            &uri,
            Some(json!({ "content": long })),
            Some(&alice_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Plain text is stored and returned exactly as sent (no encryption,
        // no escaping) — including markup-looking content.
        let text = "<b>hi</b> & \"bye\"";
        let res = call(
            &db,
            Method::POST,
            &uri,
            Some(json!({ "content": text })),
            Some(&alice_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::CREATED);
        let res = call(&db, Method::GET, &uri, None, Some(&alice_cookie)).await;
        let body = body_json(res).await;
        assert_eq!(body["messages"][0]["content"], json!(text));
    }

    #[tokio::test]
    async fn non_participants_cannot_read_or_write_a_chat() {
        let db = crate::db::init(":memory:");
        let (_alice, alice_cookie) = register_user(&db, "alice").await;
        let (bob, _bob_cookie) = register_user(&db, "bob").await;
        let (_carol, carol_cookie) = register_user(&db, "carol").await;

        let chat_id = open_chat(&db, &alice_cookie, bob).await["chat"]["id"]
            .as_i64()
            .unwrap();

        let res = call(
            &db,
            Method::POST,
            &format!("/api/chats/{chat_id}/messages"),
            Some(json!({ "content": "intruder" })),
            Some(&carol_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let res = call(
            &db,
            Method::GET,
            &format!("/api/chats/{chat_id}"),
            None,
            Some(&carol_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn chat_list_shows_counterpart_and_last_message() {
        let db = crate::db::init(":memory:");
        let (_alice, alice_cookie) = register_user(&db, "alice").await;
        let (bob, _bob_cookie) = register_user(&db, "bob").await;

        // No chats yet.
        let res = call(&db, Method::GET, "/api/chats", None, Some(&alice_cookie)).await;
        let body = body_json(res).await;
        assert_eq!(body["chats"].as_array().unwrap().len(), 0);

        let chat_id = open_chat(&db, &alice_cookie, bob).await["chat"]["id"]
            .as_i64()
            .unwrap();

        // Empty chat: last_message is null.
        let res = call(&db, Method::GET, "/api/chats", None, Some(&alice_cookie)).await;
        let body = body_json(res).await;
        assert_eq!(body["chats"][0]["user"]["username"], json!("bob"));
        assert!(body["chats"][0]["last_message"].is_null());
        assert_eq!(body["chats"][0]["unread_count"], json!(0));

        call(
            &db,
            Method::POST,
            &format!("/api/chats/{chat_id}/messages"),
            Some(json!({ "content": "first" })),
            Some(&alice_cookie),
        )
        .await;
        let (_bob_id, bob_cookie) = login_user(&db, "bob").await;
        call(
            &db,
            Method::POST,
            &format!("/api/chats/{chat_id}/messages"),
            Some(json!({ "content": "second" })),
            Some(&bob_cookie),
        )
        .await;

        let res = call(&db, Method::GET, "/api/chats", None, Some(&alice_cookie)).await;
        let body = body_json(res).await;
        assert_eq!(body["chats"].as_array().unwrap().len(), 1);
        assert_eq!(body["chats"][0]["last_message"]["content"], json!("second"));
        assert_eq!(body["chats"][0]["last_message"]["sender_id"], json!(2));
    }

    #[tokio::test]
    async fn message_status_is_sent_then_read() {
        let db = crate::db::init(":memory:");
        let (_alice, alice_cookie) = register_user(&db, "alice").await;
        let (bob, bob_cookie) = register_user(&db, "bob").await;
        let chat_id = open_chat(&db, &alice_cookie, bob).await["chat"]["id"]
            .as_i64()
            .unwrap();
        let uri = format!("/api/chats/{chat_id}/messages");

        // A freshly sent message is unread (read_at is null).
        let res = call(
            &db,
            Method::POST,
            &uri,
            Some(json!({ "content": "hi bob" })),
            Some(&alice_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::CREATED);
        let body = body_json(res).await;
        assert!(body["message"]["read_at"].is_null());

        // Fetching your own history never marks your own messages as read.
        let res = call(&db, Method::GET, &uri, None, Some(&alice_cookie)).await;
        let body = body_json(res).await;
        assert!(body["messages"][0]["read_at"].is_null());

        // The recipient loading the history reads the messages.
        let res = call(&db, Method::GET, &uri, None, Some(&bob_cookie)).await;
        let body = body_json(res).await;
        let read_at = body["messages"][0]["read_at"].as_i64().expect("read_at");
        assert!(read_at > 0);

        // The sender now sees their message as read.
        let res = call(&db, Method::GET, &uri, None, Some(&alice_cookie)).await;
        let body = body_json(res).await;
        assert!(body["messages"][0]["read_at"].as_i64().unwrap() > 0);

        // The chat list reflects the read state of the last message.
        let res = call(&db, Method::GET, "/api/chats", None, Some(&alice_cookie)).await;
        let body = body_json(res).await;
        assert!(
            body["chats"][0]["last_message"]["read_at"]
                .as_i64()
                .unwrap()
                > 0
        );

        // A message the recipient just sent is unread from their side too.
        let res = call(
            &db,
            Method::POST,
            &uri,
            Some(json!({ "content": "hey" })),
            Some(&bob_cookie),
        )
        .await;
        let body = body_json(res).await;
        assert!(body["message"]["read_at"].is_null());
    }

    #[tokio::test]
    async fn deleting_a_user_removes_their_chats_and_messages() {
        let db = crate::db::init(":memory:");
        let (_alice, alice_cookie) = register_user(&db, "alice").await;
        let (bob, _bob_cookie) = register_user(&db, "bob").await;
        let chat_id = open_chat(&db, &alice_cookie, bob).await["chat"]["id"]
            .as_i64()
            .unwrap();
        call(
            &db,
            Method::POST,
            &format!("/api/chats/{chat_id}/messages"),
            Some(json!({ "content": "bye" })),
            Some(&alice_cookie),
        )
        .await;

        // Simulate the admin block: hard delete of bob's account.
        {
            let conn = db::lock(&db);
            conn.execute("DELETE FROM users WHERE id = ?1", params![bob])
                .unwrap();
        }

        let res = call(&db, Method::GET, "/api/chats", None, Some(&alice_cookie)).await;
        let body = body_json(res).await;
        assert_eq!(body["chats"].as_array().unwrap().len(), 0);

        let res = call(
            &db,
            Method::GET,
            &format!("/api/chats/{chat_id}/messages"),
            None,
            Some(&alice_cookie),
        )
        .await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn unread_counts_are_per_viewer_and_cleared_by_reading() {
        let db = crate::db::init(":memory:");
        let (_alice, alice_cookie) = register_user(&db, "alice").await;
        let (bob, bob_cookie) = register_user(&db, "bob").await;
        let chat_id = open_chat(&db, &alice_cookie, bob).await["chat"]["id"]
            .as_i64()
            .unwrap();
        let uri = format!("/api/chats/{chat_id}/messages");

        // Alice sends two messages; Bob replies with one.
        for content in ["hello", "anyone there?"] {
            call(
                &db,
                Method::POST,
                &uri,
                Some(json!({ "content": content })),
                Some(&alice_cookie),
            )
            .await;
        }
        call(
            &db,
            Method::POST,
            &uri,
            Some(json!({ "content": "hey" })),
            Some(&bob_cookie),
        )
        .await;

        // Bob has alice's two messages unread; alice has bob's one.
        let res = call(
            &db,
            Method::GET,
            "/api/chats/unread",
            None,
            Some(&bob_cookie),
        )
        .await;
        assert_eq!(body_json(res).await["count"], json!(2));
        let res = call(
            &db,
            Method::GET,
            "/api/chats/unread",
            None,
            Some(&alice_cookie),
        )
        .await;
        assert_eq!(body_json(res).await["count"], json!(1));

        // The chat list carries the same per-chat counts.
        let res = call(&db, Method::GET, "/api/chats", None, Some(&bob_cookie)).await;
        let body = body_json(res).await;
        assert_eq!(body["chats"][0]["unread_count"], json!(2));
        let res = call(&db, Method::GET, "/api/chats", None, Some(&alice_cookie)).await;
        let body = body_json(res).await;
        assert_eq!(body["chats"][0]["unread_count"], json!(1));

        // Bob loads the history: alice's messages become read and his total
        // drops to zero; alice's count stays until she reads.
        let res = call(&db, Method::GET, &uri, None, Some(&bob_cookie)).await;
        assert_eq!(
            body_json(res).await["messages"].as_array().unwrap().len(),
            3
        );
        let res = call(
            &db,
            Method::GET,
            "/api/chats/unread",
            None,
            Some(&bob_cookie),
        )
        .await;
        assert_eq!(body_json(res).await["count"], json!(0));
        let res = call(
            &db,
            Method::GET,
            "/api/chats/unread",
            None,
            Some(&alice_cookie),
        )
        .await;
        assert_eq!(body_json(res).await["count"], json!(1));
    }
}
