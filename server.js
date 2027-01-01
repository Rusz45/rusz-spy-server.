
const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

const users = new Map();
const sessions = new Map();

const roles = [
  "ceo",
  "high owner",
  "owner",
  "tk",
  "partner",
  "moderator",
  "admin",
  "vip",
  "reseller",
  "member"
];

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function verifyPassword(password, salt, hash) {
  const actual = Buffer.from(hashPassword(password, salt), "hex");
  const expected = Buffer.from(hash, "hex");
  return actual.length === expected.length &&
    crypto.timingSafeEqual(actual, expected);
}

// Buat akun CEO melalui environment variables
if (process.env.OWNER_USERNAME && process.env.OWNER_PASSWORD) {
  const username = process.env.OWNER_USERNAME;
  const password = process.env.OWNER_PASSWORD;

  if (password.length >= 12) {
    const salt = crypto.randomBytes(16).toString("hex");
    users.set(username, {
      username,
      salt,
      hash: hashPassword(password, salt),
      role: "ceo",
      active: true
    });
  }
}

app.get("/", (req, res) => {
  res.json({ name: "Rusz Spy Server", status: "online" });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.post("/validate", (req, res) => {
  const { username, password } = req.body || {};
  const user = users.get(username);

  if (!user || !user.active ||
      !verifyPassword(password || "", user.salt, user.hash)) {
    return res.status(401).json({ valid: false });
  }

  const key = crypto.randomBytes(32).toString("hex");
  sessions.set(key, username);

  res.json({
    valid: true,
    key,
    role: user.role,
    expiredDate: null,
    listBug: [],
    listDDoS: [],
    news: []
  });
});

app.get("/myInfo", (req, res) => {
  const { key } = req.query;
  const username = sessions.get(key);
  const user = users.get(username);

  if (!user || !user.active) {
    return res.status(401).json({ valid: false });
  }

  res.json({
    valid: true,
    username: user.username,
    role: user.role,
    expiredDate: null,
    listBug: [],
    listDDoS: [],
    news: []
  });
});

app.listen(PORT, () => {
  console.log(`Rusz Spy Server berjalan di port ${PORT}`);
});

