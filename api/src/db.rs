use rusqlite::Connection;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Shared database handle. A single connection behind a mutex is plenty for
/// a small app; swap in a pool (e.g. r2d2) if the app grows.
pub type Db = Arc<Mutex<Connection>>;

/// Open (and if needed create) the SQLite database at `path` and apply the
/// schema. Use `:memory:` for tests.
pub fn init(path: &str) -> Db {
    if path != ":memory:" {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .unwrap_or_else(|e| panic!("cannot create database directory: {e}"));
            }
        }
    }

    let conn =
        Connection::open(path).unwrap_or_else(|e| panic!("cannot open database {path}: {e}"));

    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )
    .expect("cannot set database pragmas");

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT    NOT NULL,
            created_at    INTEGER NOT NULL,
            display_name  TEXT    NOT NULL DEFAULT '',
            description   TEXT    NOT NULL DEFAULT ''
         );

         CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT    PRIMARY KEY,
            user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
         );

         CREATE INDEX IF NOT EXISTS sessions_user_idx    ON sessions(user_id);
         CREATE INDEX IF NOT EXISTS sessions_expires_idx ON sessions(expires_at);

         CREATE TABLE IF NOT EXISTS chats (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_a     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            user_b     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at INTEGER NOT NULL
         );

         CREATE TABLE IF NOT EXISTS messages (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id    INTEGER NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
            sender_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            content    TEXT    NOT NULL,
            created_at INTEGER NOT NULL,
            read_at    INTEGER            -- unix seconds; NULL while unread
         );

         -- 1v1 chats: user_a is always the smaller user id, so the pair is
         -- unique regardless of who started the chat.
         CREATE UNIQUE INDEX IF NOT EXISTS chats_pair_idx    ON chats(user_a, user_b);
         CREATE INDEX        IF NOT EXISTS chats_user_b_idx  ON chats(user_b);
         CREATE INDEX        IF NOT EXISTS messages_chat_idx ON messages(chat_id);
         CREATE INDEX        IF NOT EXISTS messages_sender_idx ON messages(sender_id);",
    )
    .expect("cannot apply database schema");

    // Lightweight migration for databases created before the profile columns
    // existed. ALTER TABLE ADD COLUMN only runs when the column is missing.
    ensure_column(&conn, "users", "display_name", "TEXT NOT NULL DEFAULT ''");
    ensure_column(&conn, "users", "description", "TEXT NOT NULL DEFAULT ''");
    // Messages written before read status existed stay NULL (unread) until
    // their recipient loads the chat.
    ensure_column(&conn, "messages", "read_at", "INTEGER");

    Arc::new(Mutex::new(conn))
}

/// Add `column` to `table` if it is missing. `decl` is the column declaration
/// without the name (type and constraints).
fn ensure_column(conn: &Connection, table: &str, column: &str, decl: &str) {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .expect("cannot read table info");
    let exists = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .expect("cannot read table info")
        .filter_map(Result::ok)
        .any(|name| name == column);
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))
            .unwrap_or_else(|e| panic!("cannot add {table}.{column}: {e}"));
    }
}

/// Lock the database, tolerating a poisoned lock from a previous panic.
pub fn lock(db: &Db) -> std::sync::MutexGuard<'_, Connection> {
    db.lock().unwrap_or_else(|e| e.into_inner())
}
