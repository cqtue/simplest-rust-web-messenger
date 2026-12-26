mod auth;
mod chat;
mod db;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};

#[tokio::main]
async fn main() {
    let db_path = std::env::var("DB_PATH").unwrap_or_else(|_| "/data/messenger.db".into());
    let database = db::init(&db_path);
    eprintln!("database: {db_path}");

    let admin_password = match std::env::var("ADMIN_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            eprintln!(
                "ADMIN_PASSWORD is not set — seeding @admin with the default password \"admin\""
            );
            "admin".to_string()
        }
    };
    auth::ensure_admin(&database, &admin_password);

    let app = Router::new()
        .route("/api/health", get(|| async { "ok" }))
        .route("/api/register", post(auth::register))
        .route("/api/login", post(auth::login))
        .route("/api/logout", post(auth::logout))
        .route("/api/me", get(auth::me).patch(auth::update_me))
        .route(
            "/api/users",
            get(auth::list_users).delete(auth::bulk_delete_users),
        )
        .route(
            "/api/users/{id}",
            get(auth::get_user).delete(auth::delete_user),
        )
        .route("/api/password", post(auth::change_password))
        .route("/api/chats", get(chat::list_chats).post(chat::create_chat))
        .route("/api/chats/unread", get(chat::unread_count))
        .route("/api/chats/{id}", get(chat::get_chat))
        .route(
            "/api/chats/{id}/messages",
            get(chat::get_messages).post(chat::send_message),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(database);

    let port = std::env::var("PORT").unwrap_or_else(|_| "3000".into());
    let addr = format!("0.0.0.0:{port}");
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("cannot bind {addr}: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("listening on {addr}");

    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
