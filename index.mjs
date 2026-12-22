// Снежный Бой — онлайн-сервер: комнаты, релейный неткод и общий рейтинг.
// Запуск: npm install && npm start (порт из PORT или 8080).
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { WebSocketServer } from "ws";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8080);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const LB_FILE = path.join(DATA_DIR, "leaderboard.json");
const ACCOUNTS_FILE = path.join(DATA_DIR, "accounts.json");
const SECRET_FILE = path.join(DATA_DIR, "secret.key");
const PUBLIC_HTML = path.join(__dirname, "public", "index.html");
const ROOT_HTML = path.join(__dirname, "index.html");
const MODES = [1, 2, 3, 5]; // 1×1, 2×2, 3×3, 4×4
const TEAM_SIZE = { 1: 1, 2: 2, 3: 3, 5: 4 };
const MAX_PLAYERS_PER_ROOM = 8;

function teamSize(mode) {
  return TEAM_SIZE[mode] || 1;
}
function slotsForMode(mode) {
  return teamSize(mode) * 2;
}
function slotTeam(slot, mode) {
  return slot >= teamSize(mode) ? 1 : 0;
}
function slotOrder(mode) {
  const ts = teamSize(mode);
  const out = [];
  for (let i = 0; i < ts; i++) out.push(i, i + ts);
  return out;
}

function loadLeaderboard() {
  try {
    const raw = JSON.parse(fs.readFileSync(LB_FILE, "utf8"));
    if (Array.isArray(raw)) return raw.filter((r) => r && typeof r === "object");
  } catch {}
  return [];
}
let leaderboard = loadLeaderboard();
let saveTimer = null;
function saveLeaderboard() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      fs.writeFileSync(LB_FILE, JSON.stringify(leaderboard.slice(0, 200), null, 2));
    } catch (e) {
      console.warn("leaderboard save failed:", e?.message || e);
    }
  }, 500);
}

function cleanText(v, max = 16) {
  return String(v ?? "")
    .replace(/[\u0000-\u001f<>]/g, "")
    .trim()
    .slice(0, max);
}
function cleanProfile(raw) {
  const p = raw && typeof raw === "object" ? raw : {};
  return {
    name: cleanText(p.name, 16) || "Игрок",
    accountId: cleanText(p.accountId, 64) || undefined,
    picture:
      typeof p.picture === "string" && /^https:\/\//.test(p.picture)
        ? p.picture.slice(0, 300)
        : undefined,
    skin: cleanText(p.skin, 32) || undefined,
  };
}

// --- Локальные аккаунты: логин + пароль (scrypt), токен сессии на HMAC ---
function loadAccounts() {
  try {
    const raw = JSON.parse(fs.readFileSync(ACCOUNTS_FILE, "utf8"));
    if (Array.isArray(raw))
      return raw.filter(
        (a) =>
          a &&
          typeof a === "object" &&
          typeof a.id === "string" &&
          typeof a.login === "string" &&
          typeof a.salt === "string" &&
          typeof a.hash === "string",
      );
  } catch {}
  return [];
}
let accounts = loadAccounts();
function saveAccounts() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(ACCOUNTS_FILE, JSON.stringify(accounts, null, 2));
  } catch (e) {
    console.warn("accounts save failed:", e?.message || e);
  }
}
function loadTokenSecret() {
  try {
    const s = fs.readFileSync(SECRET_FILE, "utf8").trim();
    if (s) return Buffer.from(s, "hex");
  } catch {}
  const b = crypto.randomBytes(32);
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(SECRET_FILE, b.toString("hex"), { mode: 0o600 });
  } catch (e) {
    console.warn("secret save failed:", e?.message || e);
  }
  return b;
}
const TOKEN_SECRET = loadTokenSecret();
function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  return {
    salt,
    hash: crypto.scryptSync(String(password), salt, 64).toString("hex"),
  };
}
function verifyPassword(password, account) {
  try {
    const got = crypto.scryptSync(String(password), account.salt, 64);
    const want = Buffer.from(account.hash, "hex");
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  } catch {
    return false;
  }
}
function signToken(accountId) {
  const body = Buffer.from(
    JSON.stringify({
      sub: accountId,
      exp: Date.now() + 30 * 24 * 3600 * 1000,
    }),
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(body)
    .digest("base64url");
  return `${body}.${sig}`;
}
function verifyToken(token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  let got;
  try {
    got = Buffer.from(sig, "base64url");
  } catch {
    return null;
  }
  const want = crypto.createHmac("sha256", TOKEN_SECRET).update(body).digest();
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want))
    return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (!payload?.sub || !payload.exp || payload.exp < Date.now()) return null;
    return accounts.find((a) => a.id === payload.sub) || null;
  } catch {
    return null;
  }
}
function publicAccount(account) {
  return { id: account.id, login: account.login, name: account.name };
}
function sendAuth(ws, payload) {
  send(ws, { type: "auth", ...payload });
}
function setClientAccount(client, account) {
  client.account = account;
  const base = client.profile || {};
  client.profile = cleanProfile({
    ...base,
    name: account.name,
    accountId: account.id,
  });
}
function handleRegister(client, msg) {
  const login = String(msg.login || "").trim();
  const password = String(msg.password || "");
  const name = cleanText(msg.name || login, 16) || login;
  if (!/^[A-Za-z0-9_.-]{3,20}$/.test(login))
    return sendAuth(client.ws, {
      ok: false,
      error: "Логин: 3–20 символов, латиница, цифры, _ . -",
    });
  if (password.length < 4 || password.length > 72)
    return sendAuth(client.ws, {
      ok: false,
      error: "Пароль: от 4 до 72 символов",
    });
  const loginKey = login.toLowerCase();
  if (accounts.some((a) => (a.loginKey || a.login.toLowerCase()) === loginKey))
    return sendAuth(client.ws, { ok: false, error: "Такой логин уже занят" });
  const { salt, hash } = hashPassword(password);
  const account = {
    id: "u_" + crypto.randomBytes(8).toString("hex"),
    login,
    loginKey,
    name,
    salt,
    hash,
    createdAt: Date.now(),
  };
  accounts.push(account);
  saveAccounts();
  setClientAccount(client, account);
  sendAuth(client.ws, {
    ok: true,
    account: publicAccount(account),
    token: signToken(account.id),
  });
}
function handleLogin(client, msg) {
  const login = String(msg.login || "").trim().toLowerCase();
  const password = String(msg.password || "");
  const account = accounts.find(
    (a) => (a.loginKey || a.login.toLowerCase()) === login,
  );
  if (!account || !verifyPassword(password, account))
    return sendAuth(client.ws, { ok: false, error: "Неверный логин или пароль" });
  setClientAccount(client, account);
  sendAuth(client.ws, {
    ok: true,
    account: publicAccount(account),
    token: signToken(account.id),
  });
}
function handleTokenAuth(client, token) {
  const account = verifyToken(token);
  if (!account)
    return sendAuth(client.ws, {
      ok: false,
      error: "Сессия истекла, войди заново",
    });
  setClientAccount(client, account);
  sendAuth(client.ws, { ok: true, account: publicAccount(account), token });
}
function profileForClient(client, raw) {
  const profile = cleanProfile(raw || client.profile || {});
  if (client.account) {
    profile.accountId = client.account.id;
    if (!profile.name || profile.name === "Игрок")
      profile.name = client.account.name;
  }
  return profile;
}
function cleanInput(data) {
  const d = data && typeof data === "object" ? data : {};
  const n = (v, lo, hi, def = 0) => {
    const x = Number(v);
    return Number.isFinite(x) ? Math.max(lo, Math.min(hi, x)) : def;
  };
  return {
    x: n(d.x, -1, 1),
    y: n(d.y, -1, 1),
    yaw: n(d.yaw, -1000, 1000),
    pitch: n(d.pitch, -1.6, 1.6),
    shoot: !!d.shoot,
    jump: !!d.jump,
  };
}
function cleanAction(action) {
  const a = action && typeof action === "object" ? action : {};
  if (a.a === "wall") return { a: "wall" };
  if (a.a === "buy") {
    const i = Number(a.i);
    if (Number.isInteger(i) && i >= 0 && i < 9) return { a: "buy", i };
  }
  return null;
}

const clients = new Map(); // ws -> { id, roomCode, profile }
const rooms = new Map(); // code -> room

function newCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  for (let attempt = 0; attempt < 100; attempt++) {
    let s = "";
    const bytes = crypto.randomBytes(5);
    for (let i = 0; i < 5; i++) s += alphabet[bytes[i] % alphabet.length];
    if (!rooms.has(s)) return s;
  }
  return crypto.randomBytes(3).toString("hex").toUpperCase();
}
function findRoom(code) {
  return rooms.get(String(code || "").trim().toUpperCase());
}
function hostOf(room) {
  for (const p of room.players.values()) if (p.id === room.hostId) return p;
  return null;
}
function publicRoom(room) {
  return {
    code: room.code,
    mode: room.mode,
    map: room.map,
    dur: room.dur,
    limit: room.limit,
    hostId: room.hostId,
    state: room.state,
    seed: room.seed,
    createdAt: room.createdAt,
    players: [...room.players.values()].map((p) => ({
      id: p.id,
      name: p.name,
      accountId: p.accountId,
      picture: p.picture,
      slot: p.slot,
      team: p.team,
      host: p.id === room.hostId,
      skin: p.skin,
    })),
  };
}
function send(ws, msg) {
  if (!ws || ws.readyState !== 1) return;
  try {
    ws.send(JSON.stringify(msg));
  } catch {}
}
function sendErr(ws, message) {
  send(ws, { type: "error", message: String(message || "Ошибка сервера") });
}
function broadcastRoom(room) {
  const msg = { type: "room", room: publicRoom(room) };
  for (const p of room.players.values()) send(p.ws, msg);
}
function broadcast(room, msg, exceptId) {
  for (const p of room.players.values())
    if (p.id !== exceptId) send(p.ws, msg);
}

function makePlayer(client, profile, slot, team, isHost) {
  return {
    id: client.id,
    ws: client.ws,
    name: profile.name,
    accountId: profile.accountId,
    picture: profile.picture,
    skin: profile.skin,
    slot,
    team,
    host: !!isHost,
  };
}

function leaveRoom(client, notify = true) {
  const code = client.roomCode;
  client.roomCode = null;
  if (!code) return;
  const room = rooms.get(code);
  if (!room) return;
  if (!room.players.has(client.id)) return;
  const wasHost = room.hostId === client.id;
  room.players.delete(client.id);
  if (room.hostId !== client.id) room.hostId = room.hostId;
  if (wasHost || room.players.size === 0) {
    rooms.delete(code);
    for (const p of room.players.values()) {
      const c = clients.get(p.ws);
      if (c) c.roomCode = null;
      send(p.ws, {
        type: "roomClosed",
        message: "Хост закрыл комнату",
      });
    }
  } else if (notify) {
    broadcastRoom(room);
  }
}

function createRoom(client, msg) {
  leaveRoom(client, true);
  const mode = MODES.includes(Number(msg.mode)) ? Number(msg.mode) : 1;
  const profile = profileForClient(client, msg.profile || client.profile || {});
  client.profile = profile;
  const code = newCode();
  const room = {
    code,
    mode,
    map:
      Number.isInteger(msg.map) && msg.map >= -1 && msg.map <= 20
        ? msg.map
        : -1,
    dur: [90, 120, 180].includes(Number(msg.dur)) ? Number(msg.dur) : 120,
    limit: [20, 30, 50].includes(Number(msg.limit)) ? Number(msg.limit) : 30,
    hostId: client.id,
    players: new Map(),
    state: "lobby",
    seed: undefined,
    createdAt: Date.now(),
    lastActivity: Date.now(),
  };
  const player = makePlayer(client, profile, 0, 0, true);
  room.players.set(client.id, player);
  rooms.set(code, room);
  client.roomCode = code;
  broadcastRoom(room);
}

function joinRoom(client, msg) {
  const room = findRoom(msg.code);
  if (!room) return sendErr(client, "Комната не найдена. Проверь код.");
  if (room.state === "playing")
    return sendErr(client, "Матч уже идёт. Дождись окончания или создай новую комнату.");
  if (room.players.has(client.id)) {
    broadcastRoom(room);
    return;
  }
  if (room.players.size >= slotsForMode(room.mode))
    return sendErr(client, "В комнате уже нет свободных мест.");
  leaveRoom(client, true);
  const profile = profileForClient(client, msg.profile || client.profile || {});
  client.profile = profile;
  const taken = new Set([...room.players.values()].map((p) => p.slot));
  const slot = slotOrder(room.mode).find((s) => !taken.has(s));
  if (slot === undefined) return sendErr(client, "В комнате нет свободных мест.");
  const player = makePlayer(client, profile, slot, slotTeam(slot, room.mode), false);
  room.players.set(client.id, player);
  client.roomCode = room.code;
  broadcastRoom(room);
}

function submitScore(client, msg) {
  const profile = cleanProfile({
    name: client.account
      ? client.profile?.name || client.account.name
      : msg.name || client.profile?.name || "Игрок",
    accountId: client.account
      ? client.account.id
      : msg.accountId || client.profile?.accountId,
    picture: msg.picture || client.profile?.picture,
  });
  const key = profile.accountId ? `a:${profile.accountId}` : `g:${profile.name.toLowerCase()}`;
  let row = leaderboard.find((r) => r.key === key);
  if (!row) {
    row = {
      key,
      name: profile.name,
      accountId: profile.accountId,
      picture: profile.picture,
      wins: 0,
      score: 0,
      matches: 0,
    };
    leaderboard.push(row);
  }
  row.name = profile.name;
  if (profile.picture) row.picture = profile.picture;
  row.matches = Math.min(1e6, (row.matches || 0) + 1);
  if (msg.win) row.wins = Math.min(1e6, (row.wins || 0) + 1);
  const add = Math.max(0, Math.min(500, Math.floor(Number(msg.score) || 0)));
  row.score = Math.min(1e9, (row.score || 0) + add);
  row.updatedAt = Date.now();
  leaderboard.sort(
    (a, b) => (b.wins || 0) - (a.wins || 0) || (b.score || 0) - (a.score || 0),
  );
  leaderboard = leaderboard.slice(0, 200);
  saveLeaderboard();
  send(client.ws, {
    type: "leaderboard",
    rows: leaderboard.slice(0, 20).map(({ key: _k, ...r }) => r),
  });
}

function leaderboardRows() {
  return leaderboard.slice(0, 20).map(({ key: _k, ...r }) => r);
}

function handleMessage(ws, raw) {
  const client = clients.get(ws);
  if (!client) return;
  let msg;
  try {
    msg = JSON.parse(String(raw));
  } catch {
    return sendErr(ws, "Некорректное сообщение");
  }
  if (!msg || typeof msg !== "object") return;
  const type = msg.type;
  if (type === "ping") return send(ws, { type: "pong" });
  if (type === "register") return handleRegister(client, msg);
  if (type === "login") return handleLogin(client, msg);
  if (type === "auth") return handleTokenAuth(client, msg.token);
  if (type === "logout") {
    client.account = null;
    return;
  }
  if (type === "hello") {
    client.profile = profileForClient(client, msg.profile || {});
    return;
  }
  if (type === "create") return createRoom(client, msg);
  if (type === "join") return joinRoom(client, msg);
  if (type === "leave") {
    leaveRoom(client, true);
    return send(ws, { type: "left" });
  }
  if (type === "leaderboard")
    return send(ws, { type: "leaderboard", rows: leaderboardRows() });
  if (type === "score") return submitScore(client, msg);
  const room = client.roomCode ? rooms.get(client.roomCode) : null;
  if (!room) return sendErr(ws, "Ты не в комнате");
  const player = room.players.get(client.id);
  if (!player) return;
  room.lastActivity = Date.now();
  if (type === "start") {
    if (room.hostId !== client.id) return sendErr(ws, "Начать матч может только хост");
    if (room.state === "playing") return;
    if (room.players.size < 2)
      return sendErr(ws, "Нужно хотя бы 2 игрока (боты добавятся сами)");
    room.state = "playing";
    room.seed = Math.floor(Math.random() * 1_000_000_000) + 1;
    broadcastRoom(room);
    return;
  }
  if (type === "lobby") {
    if (room.hostId !== client.id) return;
    room.state = "lobby";
    room.seed = undefined;
    broadcastRoom(room);
    return;
  }
  if (type === "input") {
    if (room.hostId === client.id) return;
    const host = hostOf(room);
    if (host) send(host.ws, { type: "input", from: player.slot, data: cleanInput(msg.data) });
    return;
  }
  if (type === "action") {
    if (room.hostId === client.id) return;
    const action = cleanAction(msg.action);
    if (!action) return;
    const host = hostOf(room);
    if (host) send(host.ws, { type: "action", from: player.slot, action });
    return;
  }
  if (type === "state") {
    if (room.hostId !== client.id) return;
    const data = msg.data && typeof msg.data === "object" ? msg.data : null;
    if (!data) return;
    const out = JSON.stringify({ type: "state", from: player.slot, data });
    for (const p of room.players.values()) {
      if (p.id === client.id) continue;
      if (p.ws.readyState === 1) {
        try {
          p.ws.send(out);
        } catch {}
      }
    }
    return;
  }
}

const server = http.createServer((req, res) => {
  const url = (req.url || "/").split("?")[0];
  if (url === "/health") {
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
    res.end(
      JSON.stringify({
        ok: true,
        rooms: rooms.size,
        players: clients.size,
        uptime: Math.round(process.uptime()),
      }),
    );
    return;
  }
  if (url === "/" || url === "/index.html" || url === "/snowball-game-2.html") {
    try {
      const htmlFile = fs.existsSync(PUBLIC_HTML) ? PUBLIC_HTML : ROOT_HTML;
      const html = fs.readFileSync(htmlFile);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-cache",
      });
      res.end(html);
    } catch {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(
        "<h1>Снежный Бой — сервер онлайн</h1><p>Положи собранный snowball-game-2.html в server/public/index.html или открой игру с другого хостинга и укажи этот адрес в настройках онлайн-сервера.</p>",
      );
    }
    return;
  }
  res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("Not found");
});

const wss = new WebSocketServer({ server, maxPayload: 256 * 1024 });
wss.on("connection", (ws) => {
  const id = crypto.randomBytes(8).toString("hex");
  const client = { id, ws, roomCode: null, profile: null, account: null };
  clients.set(ws, client);
  send(ws, { type: "welcome", id });
  ws.on("message", (raw) => {
    try {
      handleMessage(ws, raw);
    } catch (e) {
      console.error("message error", e);
    }
  });
  ws.on("close", () => {
    try {
      leaveRoom(client, true);
    } catch {}
    clients.delete(ws);
  });
  ws.on("error", () => {});
});

// Чистим старые/пустые комнаты.
setInterval(() => {
  const now = Date.now();
  for (const [code, room] of rooms) {
    if (room.players.size === 0 || now - room.lastActivity > 6 * 3600_000) {
      rooms.delete(code);
      for (const p of room.players.values()) {
        const c = clients.get(p.ws);
        if (c) c.roomCode = null;
        send(p.ws, { type: "roomClosed", message: "Комната закрыта" });
      }
    }
  }
}, 60_000).unref();

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Snowball online server on :${PORT}`);
});
