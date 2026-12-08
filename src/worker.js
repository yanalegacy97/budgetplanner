// Petal Budget API: accounts, sessions and per-user records on Cloudflare D1.
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const unhex = h => Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
const sha = async s => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));
const json = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...h } });

async function hashPw(pw, salt) {
  const k = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 }, k, 256));
}
const same = (a, b) => { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; };

let ready;
function init(db) {
  return ready ??= db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT UNIQUE NOT NULL,salt TEXT NOT NULL,hash TEXT NOT NULL,created INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,expires INTEGER NOT NULL)"),
    db.prepare("CREATE TABLE IF NOT EXISTS records(user_id INTEGER NOT NULL,id TEXT NOT NULL,type TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(user_id,id))")
  ]).catch(e => { ready = null; throw e; });
}

const cookie = t => `sid=${t}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${t ? 2592000 : 0}`;
async function startSession(env, uid) {
  const t = hex(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare("INSERT INTO sessions VALUES(?1,?2,?3)").bind(await sha(t), uid, Date.now() + 30 * 864e5).run();
  return cookie(t);
}
const tokenOf = req => (/(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.get("Cookie") || "") || [])[1];
async function userOf(req, env) {
  const t = tokenOf(req); if (!t) return null;
  return env.DB.prepare("SELECT u.id,u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?1 AND s.expires>?2").bind(await sha(t), Date.now()).first();
}

const FIELDS = { inc: ["kind", "name", "amount", "month"], com: ["name", "amount", "cat", "due", "month", "notes", "paid"], inv: ["name", "amount", "cat", "date", "month", "notes"], sav: ["name", "amount", "cat", "month", "notes"], cfg: ["target"] };
function clean(type, d) {
  if (!d || typeof d !== "object") return null;
  const o = {};
  for (const k of FIELDS[type]) {
    const v = d[k];
    if (k === "amount" || k === "target") { if (typeof v !== "number" || !(v >= (k === "amount" ? 0.01 : 0)) || v > 1e9) return null; o[k] = v; }
    else if (k === "paid") o[k] = v === true;
    else if (k === "notes") { if (v != null && (typeof v !== "string" || v.length > 80)) return null; o[k] = v || ""; }
    else {
      if (typeof v !== "string" || !v.trim() || v.length > 80) return null;
      if (k === "month" && !/^\d{4}-\d{2}$/.test(v)) return null;
      if ((k === "due" || k === "date") && !/^\d{4}-\d{2}-\d{2}$/.test(v)) return null;
      o[k] = v;
    }
  }
  if (type === "inc" && !["Basic Salary", "Overtime (OT)", "Other Income"].includes(o.kind)) return null;
  return o;
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url), p = u.pathname, m = req.method;
    if (!p.startsWith("/api/")) return env.ASSETS.fetch(req);
    try {
      await init(env.DB);
      const origin = req.headers.get("Origin");
      if (m !== "GET" && origin && new URL(origin).host !== u.host) return json({ error: "Bad origin" }, 403);
      let body = {};
      if (m === "POST" || m === "PUT") { try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); } }

      if (p === "/api/register" && m === "POST") {
        const email = String(body.email || "").trim().toLowerCase(), pw = String(body.password || "");
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 120) return json({ error: "Enter a valid email." }, 400);
        if (pw.length < 8 || pw.length > 100) return json({ error: "Password must be 8 to 100 characters." }, 400);
        const salt = crypto.getRandomValues(new Uint8Array(16)), hash = await hashPw(pw, salt);
        let uid;
        try { uid = (await env.DB.prepare("INSERT INTO users(email,salt,hash,created) VALUES(?1,?2,?3,?4)").bind(email, hex(salt), hash, Date.now()).run()).meta.last_row_id; }
        catch { return json({ error: "That email is already registered." }, 409); }
        return json({ ok: true }, 200, { "Set-Cookie": await startSession(env, uid) });
      }
      if (p === "/api/login" && m === "POST") {
        const email = String(body.email || "").trim().toLowerCase(), pw = String(body.password || "").slice(0, 100);
        const r = await env.DB.prepare("SELECT id,salt,hash FROM users WHERE email=?1").bind(email).first();
        const h = await hashPw(pw, r ? unhex(r.salt) : new Uint8Array(16));
        if (!r || !same(h, r.hash)) return json({ error: "Incorrect email or password." }, 401);
        return json({ ok: true }, 200, { "Set-Cookie": await startSession(env, r.id) });
      }
      if (p === "/api/logout" && m === "POST") {
        const t = tokenOf(req);
        if (t) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?1").bind(await sha(t)).run();
        return json({ ok: true }, 200, { "Set-Cookie": cookie("") });
      }

      const user = await userOf(req, env);
      if (!user) return json({ error: "Please log in." }, 401);
      if (p === "/api/me" && m === "GET") return json({ email: user.email });

      if (p === "/api/records" && m === "GET") {
        const { results } = await env.DB.prepare("SELECT id,type,data FROM records WHERE user_id=?1").bind(user.id).all();
        return json({ records: results.map(r => ({ id: r.id, type: r.type, data: JSON.parse(r.data) })) });
      }
      if (p === "/api/records" && m === "DELETE") {
        await env.DB.prepare("DELETE FROM records WHERE user_id=?1").bind(user.id).run();
        return json({ ok: true });
      }
      const rm = /^\/api\/records\/(\w{3,40})$/.exec(p);
      if (rm) {
        const id = rm[1];
        if (m === "PUT") {
          const type = body.type;
          if (!FIELDS[type] || !(type === "cfg" ? id === "cfg" : /^[a-z]{3}_[a-z0-9]{4,30}$/.test(id) && id.startsWith(type + "_"))) return json({ error: "Invalid record" }, 400);
          const data = clean(type, body.data);
          if (!data) return json({ error: "Please check the values and try again." }, 400);
          await env.DB.prepare("INSERT INTO records(user_id,id,type,data) VALUES(?1,?2,?3,?4) ON CONFLICT(user_id,id) DO UPDATE SET type=excluded.type,data=excluded.data").bind(user.id, id, type, JSON.stringify(data)).run();
          return json({ ok: true });
        }
        if (m === "DELETE") {
          await env.DB.prepare("DELETE FROM records WHERE user_id=?1 AND id=?2").bind(user.id, id).run();
          return json({ ok: true });
        }
      }
      return json({ error: "Not found" }, 404);
    } catch (e) {
      return json({ error: "Server error. Please try again." }, 500);
    }
  }
};
