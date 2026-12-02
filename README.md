# NEXUS Cyber Lab

A local-first web security practice application with accounts, profiles, private notes, an admin overview, a self-check panel, and a controlled IDOR lesson using fake demo data.

## Safety first

- The app binds only to **127.0.0.1** (your own computer).
- It refuses to start when `NODE_ENV=production`.
- The intentionally vulnerable lesson route returns one fixed, fictional profile and never reads real user records.
- Do not change the host binding, deploy this training build, or use real passwords/personal data.
- The self-check only reviews this app's own security configuration. It does not scan arbitrary websites.

## Requirements

- Node.js 20+
- npm

## Start on Windows

Open this repository folder in VS Code, open Terminal, and run:

```bash
npm install
npm run dev
```

Then open **http://127.0.0.1:3000**.

Stop with `Ctrl+C`.

## First login

Register a test account. The first account in a fresh local data file gets the local admin role; later accounts are regular users. Use made-up test credentials only.

## Practice lesson: IDOR / broken object-level authorization

1. Sign in.
2. Open **Practice lab**.
3. Select **Run the IDOR lesson**.
4. The lesson requests a single fixed demo object from `/api/lab/idor?userId=2`. It is intentionally missing an ownership check, so the fictional demo object is returned.
5. Compare it with `/api/profile/:id`, where the server checks ownership (or admin role) before returning a real local profile.

The lesson is deliberately isolated from account data. It demonstrates the *shape* of an authorization bug without exposing another user's real information.

## Self-check

Sign in and choose **Run security self-check**. It verifies local configuration such as security headers, session cookie flags, password hashing, CSRF validation, login rate limiting, and loopback-only binding. It is a learning aid, not a complete security audit.

## Project structure

- `server.js` — Express API and local server
- `public/index.html` — page structure
- `public/styles.css` — responsive dark UI
- `public/app.js` — browser interactions
- `data/store.json` — created locally when the app runs (ignored by Git)

## Important limitations

This is a learning project, not a production identity platform. It uses a local JSON file and Express's in-memory session store. A real public service would need a managed database, persistent session store, HTTPS, secret management, backups, monitoring, deployment review, and the removal of all training-only routes.
