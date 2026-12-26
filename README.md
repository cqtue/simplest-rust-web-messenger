# webserv

a small 1v1 messenger web app: registration and login, user profiles, private chats with read status, and an admin panel for blocking accounts (single or bulk).

<img width="1590" height="893" alt="image" src="https://github.com/user-attachments/assets/3d6551b0-2b25-4621-816f-80fdf8f8e319" />
<img width="1590" height="892" alt="image" src="https://github.com/user-attachments/assets/0d66d022-e62f-45f4-8769-16906f701cb0" />

## stack

- frontend: static html/css/vanilla js, no build step, no frameworks
- backend: rust, axum + tokio, rusqlite (sqlite), argon2 for password hashing
- server: nginx — serves the static files and reverse-proxies `/api/` to the backend
- deployment: docker compose with two services (`web` and `api`); the sqlite database lives in a named volume

## main files

```
compose.yaml          docker compose setup: web (nginx) + api services
nginx.conf            static file routing and /api/ proxying
api/
  Cargo.toml          backend dependencies
  Dockerfile          two-stage build for the api service
  src/
    main.rs           router, env config, server binding
    db.rs             sqlite connection, pragmas, schema, migrations
    auth.rs           register/login/logout, sessions, profiles, admin and bulk blocking
    chat.rs           chat list, message history, sending messages, unread counts
site/
  pages/              all html pages (main, login, register, profiles, users,
                      chats, settings, admin, 404)
  resources/
    styles.css        the single stylesheet
    auth.js           shared helpers: api fetch wrapper, session check, escaping
```

## running

inside the directory
```
docker compose up --build
docker compose up 

the site is then served by nginx on port 80; the api listens on port 3000 inside the compose network. set `ADMIN_PASSWORD` in a `.env` file — the `@admin` account is seeded at startup with that password (defaults to `admin` if unset).
```
## database

a single sqlite file (wal mode). four tables: `users`, `sessions`, `chats`, `messages`. blocking a user is a hard delete — their sessions, chats, and messages cascade away and the username is freed.

### other

ai (local) was used for rust backend cus i kept doing the same mistakes and i've just lost my mind
you can freely use this for anything without anything, you know the CC0 stuff
only god knows what happens inside, there is ADMIN_PASSWORD in .env but it seemingly does nothing absolutely bbb
audit.md was written by ai (no way)
