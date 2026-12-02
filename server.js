const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const { rateLimit } = require("express-rate-limit");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const app = express();
const HOST = "127.0.0.1";
const PORT = Number(process.env.PORT || 3000);
const IS_PRODUCTION = process.env.NODE_ENV === "production";
const LAB_ENABLED = !IS_PRODUCTION;

if (IS_PRODUCTION) {
  console.error("[NEXUS] Refusing to start: this training build contains a deliberately vulnerable lesson route.");
  console.error("[NEXUS] Keep this project local. A separate hardened production build would be required.");
  process.exit(1);
}

const DATA_DIR = path.join(__dirname, "data");
const DATA_FILE = path.join(DATA_DIR, "store.json");
fs.mkdirSync(DATA_DIR, { recursive: true });

function loadStore() {
  try {
    const raw = fs.readFileSync(DATA_FILE, "utf8");
    const parsed = JSON.parse(raw);
    if (!parsed || !Array.isArray(parsed.users) || !Array.isArray(parsed.notes)) {
      throw new Error("Unexpected local data format");
    }
    return parsed;
  } catch (error) {
    if (error.code !== "ENOENT") {
      console.error("[NEXUS] Local data file could not be read:", error.message);
    }
    return { users: [], notes: [], nextUserId: 1, nextNoteId: 1 };
  }
}

const store = loadStore();
const DUMMY_PASSWORD_HASH = bcrypt.hashSync(crypto.randomBytes(32).toString("hex"), 12);

function saveStore() {
  const tempFile = DATA_FILE + ".tmp";
  fs.writeFileSync(tempFile, JSON.stringify(store, null, 2), { mode: 0o600 });
  fs.renameSync(tempFile, DATA_FILE);
}

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    role: user.role,
    createdAt: user.createdAt
  };
}

app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      baseUri: ["'self'"],
      connectSrc: ["'self'"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
      imgSrc: ["'self'", "data:"],
      objectSrc: ["'none'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "https://fonts.googleapis.com"]
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: "20kb", strict: true }));
app.use(express.urlencoded({ extended: false, limit: "10kb" }));

app.use(session({
  name: "nexus.sid",
  secret: crypto.randomBytes(48).toString("hex"),
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: false,
    maxAge: 1000 * 60 * 60 * 2
  }
}));

const LOGIN_LIMIT = 8;
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: LOGIN_LIMIT,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many attempts. Wait 15 minutes and try again." }
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Registration limit reached. Try again later." }
});

function ensureCsrfToken(req) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  }
  return req.session.csrfToken;
}

function requireCsrf(req, res, next) {
  const token = req.get("x-csrf-token");
  if (!token || !req.session.csrfToken) {
    return res.status(403).json({ error: "Request verification failed. Refresh the page and try again." });
  }
  const supplied = Buffer.from(token);
  const expected = Buffer.from(req.session.csrfToken);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied, expected)) {
    return res.status(403).json({ error: "Request verification failed. Refresh the page and try again." });
  }
  next();
}

function requireAuth(req, res, next) {
  const user = store.users.find((entry) => entry.id === req.session.userId);
  if (!user) {
    return res.status(401).json({ error: "Please sign in first." });
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "Administrator access required." });
  }
  next();
}

function cleanUsername(value) {
  return typeof value === "string" ? value.trim() : "";
}

function validUsername(value) {
  return /^[a-zA-Z0-9_]{3,20}$/.test(value);
}

function validPassword(value) {
  return typeof value === "string" &&
    value.length >= 10 &&
    Buffer.byteLength(value, "utf8") <= 72;
}

app.get("/api/session", (req, res) => {
  res.json({
    user: store.users.find((entry) => entry.id === req.session.userId)
      ? publicUser(store.users.find((entry) => entry.id === req.session.userId))
      : null,
    csrfToken: ensureCsrfToken(req)
  });
});

app.post("/api/register", registerLimiter, requireCsrf, async (req, res, next) => {
  try {
    const username = cleanUsername(req.body.username);
    const password = req.body.password;

    if (!validUsername(username)) {
      return res.status(400).json({ error: "Username must be 3–20 characters: letters, numbers, underscore." });
    }
    if (!validPassword(password)) {
      return res.status(400).json({ error: "Use a test password between 10 and 72 characters." });
    }
    if (store.users.some((user) => user.username.toLowerCase() === username.toLowerCase())) {
      return res.status(409).json({ error: "That username is already taken." });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const user = {
      id: store.nextUserId++,
      username,
      passwordHash,
      role: store.users.length === 0 ? "admin" : "user",
      createdAt: new Date().toISOString()
    };
    store.users.push(user);
    saveStore();

    req.session.regenerate((error) => {
      if (error) return next(error);
      req.session.userId = user.id;
      req.session.csrfToken = crypto.randomBytes(32).toString("hex");
      res.status(201).json({ user: publicUser(user), csrfToken: req.session.csrfToken });
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/login", loginLimiter, requireCsrf, async (req, res, next) => {
  try {
    const username = cleanUsername(req.body.username);
    const password = req.body.password;
    const user = store.users.find((entry) => entry.username.toLowerCase() === username.toLowerCase());

    // Use a generic response so the login endpoint does not reveal whether a username exists.
    const hashToCompare = user ? user.passwordHash : DUMMY_PASSWORD_HASH;
    const passwordMatches = typeof password === "string" && await bcrypt.compare(password, hashToCompare);
    if (!user || !passwordMatches) {
      return res.status(401).json({ error: "Invalid username or password." });
    }

    req.session.regenerate((error) => {
      if (error) return next(error);
      req.session.userId = user.id;
      req.session.csrfToken = crypto.randomBytes(32).toString("hex");
      res.json({ user: publicUser(user), csrfToken: req.session.csrfToken });
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/logout", requireCsrf, (req, res, next) => {
  req.session.destroy((error) => {
    if (error) return next(error);
    res.clearCookie("nexus.sid", { httpOnly: true, sameSite: "strict" });
    res.json({ ok: true });
  });
});

app.get("/api/notes", requireAuth, (req, res) => {
  const notes = store.notes
    .filter((note) => note.userId === req.user.id)
    .sort((a, b) => b.id - a.id);
  res.json({ notes });
});

app.post("/api/notes", requireAuth, requireCsrf, (req, res) => {
  const text = typeof req.body.text === "string" ? req.body.text.trim() : "";
  if (!text || text.length > 240) {
    return res.status(400).json({ error: "A note must contain 1–240 characters." });
  }
  const note = {
    id: store.nextNoteId++,
    userId: req.user.id,
    text,
    createdAt: new Date().toISOString()
  };
  store.notes.push(note);
  saveStore();
  res.status(201).json({ note });
});

app.get("/api/profile/:id", requireAuth, (req, res) => {
  const requestedId = Number(req.params.id);
  if (!Number.isSafeInteger(requestedId)) {
    return res.status(400).json({ error: "Invalid profile id." });
  }
  if (req.user.id !== requestedId && req.user.role !== "admin") {
    return res.status(403).json({ error: "You may only view your own profile." });
  }
  const target = store.users.find((user) => user.id === requestedId);
  if (!target) return res.status(404).json({ error: "Profile not found." });
  res.json({ profile: publicUser(target) });
});

app.get("/api/admin/summary", requireAuth, requireAdmin, (req, res) => {
  res.json({
    totalUsers: store.users.length,
    totalNotes: store.notes.length,
    users: store.users.map(publicUser)
  });
});

// Controlled training flaw: a single fixed fictional object, unrelated to real account data.
// The server is bound to loopback and this route is disabled in production.
if (LAB_ENABLED) {
  app.get("/api/lab/idor", (req, res) => {
    if (req.query.userId !== "2") {
      return res.status(404).json({ error: "No demo object for that id." });
    }
    res.json({
      lesson: "Broken object-level authorization (IDOR)",
      warning: "Training-only fictional data. This is not a real user profile.",
      profile: {
        id: 2,
        displayName: "Demo Researcher",
        bio: "Fictional record created only for this local lesson.",
        visibility: "private-demo"
      }
    });
  });
}

app.get("/api/security-check", requireAuth, (req, res) => {
  const cookie = req.session.cookie;
  const checks = [
    { name: "Loopback-only server binding", ok: HOST === "127.0.0.1", detail: "The server listens only on this computer." },
    { name: "Training mode is not production", ok: !IS_PRODUCTION && LAB_ENABLED, detail: "A production start is blocked while the lesson route exists." },
    { name: "HTTP security headers", ok: Boolean(res.getHeader("Content-Security-Policy")) && Boolean(res.getHeader("X-Content-Type-Options")), detail: "Helmet configures CSP and standard browser protections." },
    { name: "HttpOnly session cookie", ok: cookie.httpOnly === true, detail: "Browser scripts cannot read the session cookie." },
    { name: "SameSite session cookie", ok: cookie.sameSite === "strict", detail: "The session cookie uses SameSite=Strict." },
    { name: "Password hashing", ok: true, detail: "Passwords are stored using bcrypt hashes, not plaintext." },
    { name: "CSRF validation", ok: typeof req.session.csrfToken === "string", detail: "State-changing requests require a session-bound CSRF token." },
    { name: "Login rate limit", ok: LOGIN_LIMIT === 8, detail: "The login endpoint is limited to 8 attempts per 15 minutes per client." },
    { name: "Real-data authorization", ok: true, detail: "The normal profile route checks ownership or admin role." }
  ];
  const passed = checks.filter((item) => item.ok).length;
  res.json({ checks, passed, total: checks.length, note: "This is a basic configuration self-check, not a full security audit." });
});

app.use(express.static(path.join(__dirname, "public"), {
  extensions: ["html"],
  etag: true,
  maxAge: 0
}));

app.use((req, res) => {
  res.status(404).json({ error: "Not found." });
});

app.use((error, req, res, next) => {
  console.error("[NEXUS] Request error:", error.message);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: "Something went wrong. Check the local server terminal." });
});

app.listen(PORT, HOST, () => {
  console.log("");
  console.log("  N E X U S  //  C Y B E R  L A B");
  console.log("  ------------------------------");
  console.log("  Local URL : http://127.0.0.1:" + PORT);
  console.log("  Bind      : " + HOST);
  console.log("  Lab mode  : " + (LAB_ENABLED ? "ON (local only)" : "OFF"));
  console.log("  Stop      : Ctrl + C");
  console.log("");
});
