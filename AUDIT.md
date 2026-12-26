# Audit

## Stack

- **Frontend:** static HTML/CSS/vanilla JS, no build step, no frameworks.
- **Backend:** Rust, axum 0.8 + tokio, rusqlite (SQLite, `bundled`), argon2 (Argon2id), sha2, hex, rand 0.8, serde/serde_json.
- **Server:** nginx (serves static files, reverse-proxies `/api/` and `/admin` to the backend on port 3000).
- **Deployment:** Docker Compose — `web` (nginx:alpine) and `api`. Named volume `api-data` mounted at `/data` in the api container persists the SQLite database.
- **Rust edition:** 2024; toolchain used for local builds: rustc 1.100.1.
- **Git:** There's no git initialized and shouldn't.

## Directory layout

```
webserv test/
├── compose.yaml            # web + api services; api-data volume
├── nginx.conf              # static routing + /api/ proxy; /admin serves the admin page
├── .env                    # ADMIN_PASSWORD, PORT (compose interpolation)
├── api/
│   ├── Cargo.toml          # dependencies pinned below
│   ├── Cargo.lock
│   ├── Dockerfile          # two-stage: rust:1-slim-trixie build (build-essential), debian:trixie-slim runtime, USER nobody
│   └── src/
│       ├── main.rs         # router, binding, DB init
│       ├── db.rs           # connection, pragmas, schema
│       ├── auth.rs         # auth handlers, session logic, unit tests
│       └── chat.rs         # 1v1 chat handlers, unit tests
└── site/
    ├── pages/              # main, login, register, user_profile, users, chats, settings, admin, errors/404
    └── resources/          # styles.css, auth.js
```

## Backend

### Configuration (environment variables)

- `DB_PATH` — SQLite file path; default `/data/messenger.db`.
- `PORT` — listen port; default `3000`.
- `ADMIN_PASSWORD` — provided by compose; read at startup to seed the `@admin` account (falls back to the default password `admin` with a logged warning when unset/empty).

### Database (SQLite, WAL mode)

Pragmas set at startup: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`.

Schema:

```sql
CREATE TABLE users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,         -- unix seconds
    display_name  TEXT    NOT NULL DEFAULT '',  -- empty falls back to username
    description   TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE sessions (
    token_hash TEXT    PRIMARY KEY,         -- SHA-256 hex of the session token
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
-- indexes: sessions(user_id), sessions(expires_at)

CREATE TABLE chats (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_a     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    user_b     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL
);

CREATE TABLE messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id    INTEGER NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
    sender_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content    TEXT    NOT NULL,            -- plain text, stored verbatim, unencrypted
    created_at INTEGER NOT NULL,
    read_at    INTEGER                      -- unix seconds; NULL = unread by the recipient
);
-- indexes: chats(user_a, user_b) UNIQUE, chats(user_b), messages(chat_id), messages(sender_id)
```

Chats are 1v1 only. A chat is an unordered pair of users stored as `(user_a, user_b)` with `user_a < user_b`, enforced by a UNIQUE index, so a pair maps to exactly one row no matter who opens it first (`POST /api/chats` is get-or-create). `ON DELETE CASCADE` on both user references means blocking a user removes their chats and messages for everyone. Both participants read the same `messages` rows — history is per chat, not per user.

Each message carries a read status: `read_at` stays NULL (sent) until the recipient loads the chat history. `GET /api/chats/{id}/messages` marks the viewer's unread incoming messages as read as a side effect of fetching, so the sender sees the message turn read on their next poll. Messages written before the column existed stay NULL until their recipient reads them.

Databases created before the profile columns existed are migrated at startup: `ensure_column` in `db.rs` checks `PRAGMA table_info` and runs `ALTER TABLE ... ADD COLUMN` only when a column is missing. It currently migrates `users.display_name`, `users.description`, and `messages.read_at`.

Access pattern: one `Connection` wrapped in `Arc<Mutex<Connection>>`; poisoning tolerated via `into_inner()`.

### Endpoints

| Method | Path                | Auth   | Success | Errors |
|--------|---------------------|--------|---------|--------|
| GET    | `/api/health`       | none   | 200 `"ok"` | — |
| POST   | `/api/register`     | none   | 201 `{user:{id,username}}` + Set-Cookie | 400 validation, 409 duplicate username |
| POST   | `/api/login`        | none   | 200 `{user:{id,username}}` + Set-Cookie | 401 `invalid username or password` |
| POST   | `/api/logout`       | cookie | 200 `{ok:true}` + cookie cleared (Max-Age=0), idempotent | — |
| GET    | `/api/me`           | cookie | 200 `{user:{id,username,display_name,description,created_at}}` | 401 |
| PATCH  | `/api/me`           | cookie | 200 updated `{user:{...}}` | 400 validation / nothing to update, 401 |
| GET    | `/api/users`        | cookie | 200 `{users:[{id,username,display_name,description,created_at}]}` ordered by id | 401 |
| GET    | `/api/users/{id}`   | cookie | 200 `{user:{...}}` | 400 invalid id, 401, 404 user not found |
| DELETE | `/api/users/{id}`   | admin cookie | 200 `{ok:true}` | 401, 403 not admin, 404 user not found |
| DELETE | `/api/users`        | admin cookie | 200 `{ok:true,deleted:<n>,not_found:[…]}` — blocks every id in `{ids:[…]}` | 400 empty/invalid/too many ids, 401, 403 not admin |
| POST   | `/api/password`     | cookie | 200 `{ok:true}` | 400 validation, 401 wrong current password |
| GET    | `/api/chats`        | cookie | 200 `{chats:[{id,created_at,user:{id,username,display_name},last_message:{content,created_at,sender_id,read_at\|null}\|null,unread_count}]}` newest activity first | 401 |
| GET    | `/api/chats/unread` | cookie | 200 `{count}` — total unread incoming messages across all of the viewer's chats | 401 |
| POST   | `/api/chats`        | cookie | 200 `{chat:{id,created_at,user:{…}}}` — get-or-create the 1v1 chat with `{user_id}` | 400 self-chat, 401, 404 user not found |
| GET    | `/api/chats/{id}`   | cookie | 200 `{chat:{…}}` (counterpart profile) | 400 invalid id, 401, 404 chat not found or not a participant |
| GET    | `/api/chats/{id}/messages` | cookie | 200 `{messages:[{id,sender_id,content,created_at,read_at}]}` oldest first; marks the viewer's unread incoming messages as read | 400 invalid id, 401, 404 chat not found or not a participant |
| POST   | `/api/chats/{id}/messages` | cookie | 201 `{message:{id,sender_id,content,created_at,read_at:null}}` | 400 empty/over-length, 401, 404 chat not found or not a participant |

All errors are JSON `{ "error": <message> }`. Bodies: auth endpoints take `{username, password}`; `PATCH /api/me` takes optional `{display_name, description}` (at least one); `POST /api/password` takes `{current_password, new_password}`; `POST /api/chats` takes `{user_id}`; `POST /api/chats/{id}/messages` takes `{content}` (1–2000 chars, trimmed); `DELETE /api/users` takes `{ids:[…]}` (1–100 positive integers). Body limit: 16 KiB (`DefaultBodyLimit`). Login failures (unknown user vs wrong password) return the identical message. Expired sessions are deleted opportunistically on each login. Password hashes are never exposed by any endpoint.

`PATCH /api/me` updates only the provided fields; the username is deliberately not updatable. `POST /api/password` requires the current password, keeps the session used for the request, and deletes all of that user's other sessions.

### Authentication details

- Usernames: trimmed; 3–24 chars; `[A-Za-z0-9_]` only; unique case-insensitively (`COLLATE NOCASE`), so login also matches case-insensitively. Fixed at registration — profiles can change display name and description, never the username.
- Display names: trimmed; 1–32 chars. Registration defaults `display_name` to the username; stored empty values (pre-migration rows) fall back to the username in API responses.
- Descriptions: trimmed; up to 500 chars; optional, may be empty.
- Passwords: 8–128 chars; hashed with Argon2id (argon2 crate defaults, per-user salt); stored as the standard encoded PHC string (`$argon2...`).
- Sessions: 32 random bytes (CSPRNG) hex-encoded; cookie value is the plain token, DB stores only its SHA-256 hex.
- Cookie: name `session`, `Path=/`, `HttpOnly`, `SameSite=Lax`, `Max-Age=604800` (7 days, fixed). No `Secure` flag (deployment currently plain HTTP).

### Admin account

- The `@admin` account is seeded at startup (`ensure_admin` in `auth.rs`) if no user with that username exists; the password comes from `ADMIN_PASSWORD` (default `admin` when unset). Security is deliberately not a concern yet — admin is identified purely by the username, case-insensitively.
- `DELETE /api/users/{id}` is admin-only and deletes the account completely: the username is freed (unique constraint no longer blocks it) and the user's sessions cascade away, so the blocked user is silently logged out — no warning, every subsequent request is 401.
- `DELETE /api/users` with `{ids:[…]}` blocks many accounts in one request (max 100 ids). Each deletion cascades exactly as the single-user variant; ids that match no account are skipped and reported back in `not_found`, and the count actually removed is in `deleted`.
- Admin acts as a normal user everywhere else: listed by `GET /api/users`, has a profile, can change their password, and can block any account including their own.

## Frontend

- `resources/auth.js` — shared helpers: `apiFetch` (JSON fetch wrapper), `getCurrentUser`, `logout`, `showError`, `escapeHtml` (all user-generated text is escaped before `innerHTML`), `formatDate` (unix seconds → locale date).
- `resources/styles.css` — single stylesheet: flat blue/gray palette, Verdana/Tahoma 13px, thin 1px borders, centered 380px column (`.wrap`), no images.
- Pages call the API from inline `<script>`; login/register redirect to `/` on success and redirect logged-in visitors away; `main.html` renders login state from `/api/me` and links to profile/chats/users/settings, and polls `GET /api/chats/unread` every 4 s — while the count is above zero it shows a plain-text `you have X new messages!` note under the heading.
- `user_profile.html` — shows display name, username (profile id), registration date, and description. Own profile (no `?id=`, or own id) adds an edit form for display name and description (`PATCH /api/me`); another user's profile via `/user_profile?id=N` is read-only (`GET /api/users/{id}`) and adds a `message` link into a chat with that user.
- `users.html` — lists all registered users (requires login; redirects to `/login`), each linking to their profile plus a `message` button into a chat with them (hidden for the viewer's own account).
- `chats.html` — the unified chats page at `/chats` (requires login): a two-panel layout with the chat list on the left and the 1v1 conversation on the right. The list shows every chat of the logged-in user — counterpart display name/username, with a red unread count after the display name when the counterpart has messages the viewer has not read, and a last-message preview (`you: …` when the last message is the viewer's, with ✓/✓✓ status ticks on it) — and the active chat is highlighted. Selecting a chat swaps the right panel in place (`history.replaceState` to `/chats?id=N`; the list items keep plain `href`s so middle-click still opens a tab). `?user=N` get-or-creates a chat with that user via `POST /api/chats` first; with no parameters the most recent chat is opened automatically. The conversation is a scrollable message box (own messages right-aligned blue, counterpart left-aligned, ✓/✓✓ next to the timestamp on own messages), textarea + send button (Enter sends, Shift+Enter newline), and the page polls `GET /api/chats` and `GET /api/chats/{id}/messages` every 4 s, re-rendering each panel only when its payload signature changes (messages: new message or read-state change; list: preview, order, or read state); the opened chat's red unread count is also cleared immediately on the client once its history fetch succeeds, since that fetch is what marks the messages read. An unknown/unavailable chat shows an error in the right panel while the list stays usable; "no chats yet" / "select a chat" empty states cover the rest.
- `chat.html` — removed; nginx 302-redirects `/chat` → `/chats` (query string preserved) so old `/chat?id=N` and `/chat?user=N` links keep working.
- `settings.html` — account management: password change form (current + new + confirm) calling `POST /api/password`; username shown as fixed.
- `admin.html` — admin-only user management at `/admin`: redirects logged-out visitors to `/login` and non-admins to `/`; lists all users (including `@admin` itself), each row with a select checkbox plus a block button that confirms, then `DELETE /api/users/{id}` and reloads the list. A bulk bar on top (a select-all checkbox and a `block selected (N)` button, disabled until something is picked) selects many accounts and blocks them in one click via `DELETE /api/users` with `{ids:[…]}`. Blocking yourself — single or bulk — redirects to `/login` (the session is gone).
- `main.html` adds an `admin` link to the nav, shown only when the logged-in user is `@admin`.
- nginx URL mapping: `/` → `pages/main.html`; `/login`, `/register`, `/user_profile`, `/users`, `/chats`, `/settings`, `/admin` → corresponding `pages/*.html` (the new pages are covered by the generic `try_files` rule; `/admin` also has an explicit `try_files` location); `/chat` → 302 to `/chats` with the query string preserved; `/pages/X.html` → 302 to `/X`; missing → `pages/errors/404.html`.

## Known technical gaps (factual state)

- Admin has no separate role or auth: anyone holding a session for the username `admin` is admin, and the seeded admin password defaults to `admin` when `ADMIN_PASSWORD` is unset. Blocking is a hard delete — there is no unblock/restore path. Blocking a user also deletes their chats and messages (cascade).
- No rate limiting or lockout on `/api/login` and `/api/register`.
- No CSRF tokens; protection relies solely on `SameSite=Lax`.
- No `Secure` cookie flag; TLS not configured.
- Chat delivery is polling (every 4 s from the unified `/chats` page, plus a 4 s unread-count poll on the home page), not push — no WebSocket/SSE. Read status is derived from that polling, so a sender sees ✓✓ only after the counterpart's client has polled (up to one poll interval late); there is no per-message delivery receipt beyond sent/read and no typing indicator. Message history has no pagination; `GET /api/chats/{id}/messages` returns all rows. Messages are plain text stored unencrypted by design.
- `GET /api/users` returns every user in one response (no pagination or search).
- Session rows accumulate until the next login prunes them (no periodic cleanup job).
