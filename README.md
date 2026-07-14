# Secure Login System

A secure login web app built with Node.js, Express, SQLite, and bcrypt.

## Features → how they're implemented

| Requirement | Implementation |
|---|---|
| Hashed passwords | `bcrypt` with 12 salt rounds (`server.js`, `SALT_ROUNDS`) |
| Input validation | `express-validator` on every form (email format, password strength, confirm-match, 6-digit TOTP codes) |
| SQL injection protection | `better-sqlite3` with `?` parameterized queries everywhere — no string-built SQL (`db.js`, `server.js`) |
| Session management | `express-session` with an `httpOnly`, `sameSite=lax` cookie; session ID is regenerated on every successful login to prevent session fixation |
| Logout | `POST /logout` destroys the session and clears the cookie |
| Optional 2FA | TOTP via `speakeasy` + QR provisioning via `qrcode` — users can turn it on/off from the dashboard |
| Extra hardening | `helmet` security headers, rate limiting on auth routes, account lockout after 5 failed logins (15 min), generic "invalid email or password" message so login can't be used to enumerate accounts |

## Setup

```bash
npm install
cp .env.example .env
# edit .env and set a real random SESSION_SECRET
npm start
```

Then open http://localhost:3000

The SQLite database file is created automatically at `db/app.db` on first run.

## Trying 2FA

1. Register and log in.
2. On the dashboard, click **Enable 2FA**.
3. Scan the QR code with Google Authenticator, Authy, or any TOTP app (or enter the manual key).
4. Enter the 6-digit code to confirm.
5. Log out and log back in — you'll now be prompted for a code after your password.

## Notes for production use

- Set `NODE_ENV=production` so session cookies require HTTPS.
- Put this behind HTTPS (e.g. via a reverse proxy like nginx or a platform that terminates TLS).
- Set a long, random `SESSION_SECRET` (e.g. `openssl rand -hex 32`).
- Consider adding CSRF tokens (e.g. `csrf-csrf` package) if you add any state-changing GET-triggered actions.
- Consider adding email verification and a password-reset flow if this goes beyond a course project.
