/* Offcourse: сервер аккаунтов. Node 18+, без зависимостей.
   Страницы отдаются из этой папки, данные учеников лежат в STORE_DIR/users.json. */
"use strict";
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");
const { promisify } = require("util");
const scrypt = promisify(crypto.scrypt);

const ROOT = __dirname;
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "127.0.0.1";
const COOKIE_SECURE = process.env.COOKIE_SECURE === "1";
const TRUST_PROXY = process.env.TRUST_PROXY === "1";
const STORE_DIR = process.env.STORE_DIR || path.join(ROOT, "storage");
const USERS_FILE = path.join(STORE_DIR, "users.json");
const AUTH_FILE = path.join(STORE_DIR, "sessions.json");
const MIN = 60000, AUTH_TTL = 30 * 24 * 3600 * 1000;
fs.mkdirSync(STORE_DIR, { recursive: true });

/* ---------- хранилище ---------- */
function readJson(f, def) { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch (e) { return def; } }
function writeJson(f, v) { const tmp = f + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(v, null, 2), { mode: 0o600 }); fs.renameSync(tmp, f); }
let USERS = readJson(USERS_FILE, []);
let saveTimer = null;
const scheduleSave = () => { if (!saveTimer) saveTimer = setTimeout(flush, 800); };
function flush() { if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; } writeJson(USERS_FILE, USERS); writeJson(AUTH_FILE, Object.fromEntries(sessions)); }
const sessions = new Map(Object.entries(readJson(AUTH_FILE, {})).filter(([, s]) => s && s.exp > Date.now()));
process.on("SIGINT", () => { flush(); process.exit(0); });
process.on("SIGTERM", () => { flush(); process.exit(0); });

/* ---------- пароли и входы ---------- */
async function hashPw(pw, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, "hex") : crypto.randomBytes(16);
  return { salt: salt.toString("hex"), hash: (await scrypt(Buffer.from(pw, "utf8"), salt, 32)).toString("hex") };
}
async function checkPw(pw, rec) {
  const { hash } = await hashPw(pw, rec.salt);
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(rec.hash, "hex"));
}
const DUMMY = { salt: "00".repeat(16), hash: "00".repeat(32) };
const tokKey = t => crypto.createHash("sha256").update(String(t)).digest("hex");
const cookies = req => { const o = {}; String(req.headers.cookie || "").split(";").forEach(p => { const i = p.indexOf("="); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); }); return o; };
function current(req) {
  const t = cookies(req).ot; if (!t) return null;
  const k = tokKey(t), s = sessions.get(k);
  if (!s || s.exp < Date.now()) return null;
  const user = USERS.find(u => u.id === s.uid);
  return user ? { key: k, user } : null;
}
function startSession(res, user) {
  const t = crypto.randomBytes(32).toString("hex");
  sessions.set(tokKey(t), { uid: user.id, exp: Date.now() + AUTH_TTL });
  res.setHeader("Set-Cookie", "ot=" + t + "; HttpOnly; SameSite=Lax; Path=/; Max-Age=" + AUTH_TTL / 1000 + (COOKIE_SECURE ? "; Secure" : ""));
  user.lastLoginAt = new Date().toISOString(); scheduleSave();
}

/* ---------- ограничения ---------- */
const buckets = new Map();
const tooMany = (key, limit, win) => { const now = Date.now(), a = (buckets.get(key) || []).filter(t => now - t < win); buckets.set(key, a); return a.length >= limit; };
const hit = key => { const a = buckets.get(key) || []; a.push(Date.now()); buckets.set(key, a); };
setInterval(() => { const n = Date.now(); for (const [k, a] of buckets) { const f = a.filter(t => n - t < 3600000); f.length ? buckets.set(k, f) : buckets.delete(k); } for (const [k, s] of sessions) if (s.exp < n) sessions.delete(k); }, MIN).unref();
const clientIp = req => { const h = req.headers["x-forwarded-for"]; if (!TRUST_PROXY || !h) return req.socket.remoteAddress; const p = String(h).split(",").map(x => x.trim()).filter(Boolean); return p[p.length - 1] || req.socket.remoteAddress; };
function sameOrigin(req) {
  const sf = req.headers["sec-fetch-site"]; if (sf && sf !== "same-origin" && sf !== "none") return false;
  const o = req.headers.origin; if (!o) return true;
  try { return new URL(o).host === req.headers.host; } catch (e) { return false; }
}

/* ---------- проверки полей ---------- */
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;
const cleanName = s => String(s || "").replace(/[<>&"'\u0000-\u001f]/g, "").trim().slice(0, 80);
const cleanPhone = s => { const d = String(s || "").replace(/[^\d+]/g, ""); return /^\+?\d{10,15}$/.test(d) ? d : ""; };
const goodPw = p => typeof p === "string" && p.length >= 8 && p.length <= 100;
const cleanId = s => String(s || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 60);

/* ---------- ответы ---------- */
const send = (res, code, obj) => { res.setHeader("Content-Type", "application/json; charset=utf-8"); res.setHeader("Cache-Control", "no-store"); res.writeHead(code); res.end(JSON.stringify(obj)); };
const readBody = req => new Promise((ok, bad) => { let raw = ""; req.on("data", c => { raw += c; if (raw.length > 8192) { bad(new Error("big")); req.destroy(); } }); req.on("end", () => { try { ok(JSON.parse(raw || "{}")); } catch (e) { bad(e); } }); req.on("error", bad); });

/* Что ученик видит о себе. Пароль и служебные поля не отдаём. */
function view(u) {
  return {
    name: u.name, phone: u.phone, email: u.email,
    plan: u.plan || null,                    // { name, until }: выдаёт владелец
    current: u.current || { profession: null, skill: null },
    progress: Object.values(u.progress || {}),
    settings: u.settings || { notifyLessons: false, notifyNews: false }
  };
}

/* ---------- API ---------- */
async function api(req, res, p) {
  const ip = clientIp(req);
  if (req.method === "GET" && p === "/api/me") { const a = current(req); return send(res, a ? 200 : 401, a ? { ok: true, user: view(a.user) } : { ok: false }); }
  if (req.method !== "POST") return send(res, 405, { ok: false });
  if (!sameOrigin(req)) return send(res, 403, { ok: false, error: "origin" });
  if (!/^application\/json/i.test(req.headers["content-type"] || "")) return send(res, 415, { ok: false });
  let b; try { b = await readBody(req); } catch (e) { return send(res, 400, { ok: false, error: "bad_json" }); }

  if (p === "/api/register") {
    if (tooMany("reg:" + ip, 5, 60 * MIN)) return send(res, 429, { ok: false, error: "slow" });
    hit("reg:" + ip);
    const name = cleanName(b.name), phone = cleanPhone(b.phone), email = String(b.email || "").trim().toLowerCase();
    if (!name) return send(res, 400, { ok: false, error: "name" });
    if (!phone) return send(res, 400, { ok: false, error: "phone" });
    if (!EMAIL_RE.test(email)) return send(res, 400, { ok: false, error: "email" });
    if (!goodPw(b.password)) return send(res, 400, { ok: false, error: "password" });
    if (USERS.some(u => u.email === email)) return send(res, 409, { ok: false, error: "exists" });
    const u = { id: crypto.randomBytes(8).toString("hex"), name, phone, email, pw: await hashPw(b.password), createdAt: new Date().toISOString(), plan: null, current: { profession: null, skill: null }, progress: {}, settings: { notifyLessons: false, notifyNews: false } };
    USERS.push(u); startSession(res, u); scheduleSave();
    return send(res, 200, { ok: true, user: view(u) });
  }
  if (p === "/api/login") {
    const email = String(b.email || "").trim().toLowerCase();
    if (tooMany("login:" + ip, 20, 15 * MIN) || tooMany("loginu:" + email, 8, 15 * MIN)) return send(res, 429, { ok: false, error: "slow" });
    hit("login:" + ip); hit("loginu:" + email);
    const u = USERS.find(x => x.email === email);
    const ok = await checkPw(String(b.password || ""), u ? u.pw : DUMMY);   // всегда считаем хеш, чтобы по времени нельзя было узнать, есть ли такая почта
    if (!u || !ok || u.blocked) return send(res, 401, { ok: false, error: "credentials" });
    startSession(res, u);
    return send(res, 200, { ok: true, user: view(u) });
  }
  const a = current(req);
  if (!a) return send(res, 401, { ok: false });
  const u = a.user;
  if (p === "/api/logout") { sessions.delete(a.key); res.setHeader("Set-Cookie", "ot=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0" + (COOKIE_SECURE ? "; Secure" : "")); scheduleSave(); return send(res, 200, { ok: true }); }
  if (p === "/api/profile") {
    const name = cleanName(b.name), phone = cleanPhone(b.phone), email = String(b.email || "").trim().toLowerCase();
    if (!name || !phone || !EMAIL_RE.test(email)) return send(res, 400, { ok: false, error: "fields" });
    if (email !== u.email && USERS.some(x => x.email === email)) return send(res, 409, { ok: false, error: "exists" });
    u.name = name; u.phone = phone; u.email = email; scheduleSave();
    return send(res, 200, { ok: true, user: view(u) });
  }
  if (p === "/api/password") {
    if (tooMany("pw:" + u.id, 5, 15 * MIN)) return send(res, 429, { ok: false, error: "slow" });
    hit("pw:" + u.id);
    if (!(await checkPw(String(b.current || ""), u.pw))) return send(res, 403, { ok: false, error: "current" });
    if (!goodPw(b.next)) return send(res, 400, { ok: false, error: "password" });
    u.pw = await hashPw(b.next);
    for (const [k, s] of sessions) if (s.uid === u.id && k !== a.key) sessions.delete(k);   // остальные входы закрываем
    scheduleSave(); return send(res, 200, { ok: true });
  }
  if (p === "/api/settings") {
    u.settings = { notifyLessons: !!b.notifyLessons, notifyNews: !!b.notifyNews }; scheduleSave();
    return send(res, 200, { ok: true, user: view(u) });
  }
  if (p === "/api/enroll") {                   // выбрать профессию или навык, который осваиваешь сейчас
    const kind = b.kind === "skill" ? "skill" : b.kind === "profession" ? "profession" : "", id = cleanId(b.id);
    if (!kind || !id) return send(res, 400, { ok: false, error: "fields" });
    const key = kind + ":" + id;
    u.progress = u.progress || {};
    if (!u.progress[key]) u.progress[key] = { kind, id, title: cleanName(b.title) || id, total: Math.max(0, Math.min(500, Number(b.total) || 0)), done: [], at: new Date().toISOString() };
    u.current = u.current || {}; u.current[kind] = id; scheduleSave();
    return send(res, 200, { ok: true, user: view(u) });
  }
  if (p === "/api/progress") {                 // отметить шаг пройденным
    const kind = b.kind === "skill" ? "skill" : "profession", id = cleanId(b.id), step = Number(b.step);
    const rec = (u.progress || {})[kind + ":" + id];
    if (!rec || !Number.isInteger(step) || step < 0 || step > 499) return send(res, 400, { ok: false, error: "fields" });
    if (!rec.done.includes(step)) rec.done.push(step);
    rec.at = new Date().toISOString(); scheduleSave();
    return send(res, 200, { ok: true, user: view(u) });
  }
  return send(res, 404, { ok: false });
}

/* ---------- страницы ---------- */
const HTML = "text/html; charset=utf-8";
const STATIC = { "/": ["index.html", HTML], "/site.css": ["site.css", "text/css; charset=utf-8"] };
["index", "about", "pricing", "privacy", "terms", "pay-result", "login", "cabinet", "lesson"].forEach(n => { STATIC["/" + n + ".html"] = [n + ".html", HTML]; });
["hero.mp4:video/mp4", "hero.jpg:image/jpeg", "shveya.jpg:image/jpeg", "santehnik.jpg:image/jpeg"].forEach(m => { const [n, type] = m.split(":"); STATIC["/media/" + n] = ["media/" + n, type]; });
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'";

http.createServer((req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff"); res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin"); res.setHeader("Content-Security-Policy", CSP);
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
  if (COOKIE_SECURE) res.setHeader("Strict-Transport-Security", "max-age=31536000");
  const p = String(req.url || "/").split("?")[0];
  if (p.startsWith("/api/")) return api(req, res, p).catch(e => { console.error("[api]", e.message); if (!res.headersSent) send(res, 500, { ok: false }); });
  const s = STATIC[p];
  if ((req.method !== "GET" && req.method !== "HEAD") || !s) { res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" }); return res.end("Не найдено"); }
  fs.readFile(path.join(ROOT, s[0]), (err, data) => {
    if (err) { res.writeHead(404); return res.end(); }
    const head = { "Content-Type": s[1], "Cache-Control": "no-cache", "Accept-Ranges": "bytes" };
    let code = 200, body = data;
    const r = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || ""); // Safari проигрывает видео только по частям
    if (r && (r[1] || r[2])) {
      const from = r[1] ? Number(r[1]) : Math.max(0, data.length - Number(r[2]));
      const to = r[1] && r[2] ? Math.min(Number(r[2]), data.length - 1) : data.length - 1;
      if (from > to) { res.writeHead(416, { "Content-Range": "bytes */" + data.length }); return res.end(); }
      code = 206; body = data.subarray(from, to + 1); head["Content-Range"] = "bytes " + from + "-" + to + "/" + data.length;
    }
    head["Content-Length"] = body.length;
    res.writeHead(code, head); res.end(req.method === "HEAD" ? undefined : body);
  });
}).listen(PORT, HOST, () => console.log("Offcourse: http://" + HOST + ":" + PORT));
