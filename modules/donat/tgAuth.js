/**
 * Donat sayti uchun Telegram orqali kirish (starsjoy.uz/donat va boshqa saytlar).
 *
 * Nega cookie emas: donat sahifasi bir domenda (starsjoy.uz), API boshqasida (vitahealth.uz).
 * Brauzerlar boshqa domen cookie'sini to'sadi, shuning uchun sessiya tokeni sahifada saqlanadi
 * va har so'rovda "Authorization: Bearer <token>" bilan yuboriladi.
 *
 * Oqim:
 *  1) Sayt → POST /api/donat/auth/start  → { rid, secret, url: t.me/<bot>?start=dl_<rid> }
 *  2) Mijoz botda Start bosadi → bot "Tasdiqlash" tugmasini beradi (begona havola bilan kirib qolmasin)
 *  3) Tugma bosilganda so'rov shu Telegram akkauntiga bog'lanadi (claimDonatLogin)
 *  4) Sayt → POST /api/donat/auth/poll { rid, secret } → { token, user } (bir marta beriladi)
 *
 * rid ochiq (havolada), secret faqat brauzerda: rid'ni bilgan boshqa odam tokenni ololmaydi.
 * Bazada token va secret'ning o'zi emas, faqat SHA-256 xeshi saqlanadi. Sessiya jadvali —
 * brauzer versiyasi bilan umumiy web_sessions (source = 'donat').
 */
import crypto from "crypto";

const LOGIN_TTL_MIN = 10;
const SESSION_DAYS = 60;
const CACHE_MS = 60_000;
export const DONAT_LOGIN_PREFIX = "dl_";
const RID_RE = /^[A-Za-z0-9_-]{20,32}$/;

const sha256 = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const rnd = (n) => crypto.randomBytes(n).toString("base64url");

function pickUser(u) {
  if (!u || !u.id) return null;
  const out = { id: Number(u.id) };
  for (const k of ["first_name", "last_name", "username", "language_code"]) {
    if (u[k] !== undefined && u[k] !== null && u[k] !== "") out[k] = u[k];
  }
  return out;
}

export async function ensureDonatAuthTables(pool) {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS donat_login_requests (
      rid TEXT PRIMARY KEY,
      secret_hash TEXT NOT NULL,
      lang TEXT,
      return_url TEXT,
      user_id BIGINT,
      user_json JSONB,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      confirmed_at TIMESTAMPTZ,
      used_at TIMESTAMPTZ
    )`);
  // web_sessions brauzer versiyasi moduli (webAuth) bilan umumiy; u yaratmagan bo'lsa ham ishlasin
  await pool.query(`
    CREATE TABLE IF NOT EXISTS web_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT NOT NULL,
      user_json JSONB NOT NULL,
      source TEXT NOT NULL DEFAULT 'handoff',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL,
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      revoked_at TIMESTAMPTZ,
      user_agent TEXT
    )`);
}

/** Bot: /start dl_<rid> — so'rov hali amal qiladimi (tasdiqlash tugmasini ko'rsatish uchun) */
export function parseDonatLoginPayload(payload) {
  const p = String(payload || "");
  if (!p.startsWith(DONAT_LOGIN_PREFIX)) return null;
  const rid = p.slice(DONAT_LOGIN_PREFIX.length);
  return RID_RE.test(rid) ? rid : null;
}

export async function peekDonatLogin(pool, rid) {
  const r = await pool.query(
    `SELECT lang, return_url FROM donat_login_requests
      WHERE rid = $1 AND expires_at > NOW() AND confirmed_at IS NULL`,
    [rid]
  );
  return r.rows[0] || null;
}

/** Bot: "Tasdiqlash" bosildi — so'rov shu Telegram akkauntiga bog'lanadi (bir marta) */
export async function claimDonatLogin(pool, rid, from) {
  const user = pickUser(from);
  if (!user || !RID_RE.test(String(rid || ""))) return null;
  const r = await pool.query(
    `UPDATE donat_login_requests SET user_id = $2, user_json = $3, confirmed_at = NOW()
      WHERE rid = $1 AND expires_at > NOW() AND confirmed_at IS NULL
      RETURNING lang, return_url`,
    [rid, user.id, JSON.stringify(user)]
  );
  return r.rows[0] || null;
}

/** Bot tugmasi uchun qaytish havolasi: faqat ruxsat etilgan saytlar */
export function safeReturnUrl(url, allowedHosts) {
  try {
    const u = new URL(String(url || ""));
    if (u.protocol !== "https:") return null;
    const ok = allowedHosts.some((h) => u.hostname === h || u.hostname.endsWith(`.${h}`));
    return ok ? u.toString().slice(0, 300) : null;
  } catch {
    return null;
  }
}

/**
 * @param {object} o
 * @param {import('pg').Pool} o.pool
 * @param {string} o.botUsername — masalan "StarsjoyBot"
 * @param {string[]} o.allowedHosts — qaytish havolasi uchun (starsjoy.uz ...)
 * @param {(req) => Promise<object|null>} [o.fallbackUser] — Mini App initData / brauzer cookie
 */
export function createDonatAuth({ pool, botUsername, allowedHosts = [], fallbackUser }) {
  const cache = new Map(); // token_hash -> { user, at }
  const ready = ensureDonatAuthTables(pool).catch((e) => console.error("❌ donat auth jadval:", e.message));

  setInterval(() => {
    pool.query(`DELETE FROM donat_login_requests WHERE expires_at < NOW() - INTERVAL '1 day'`).catch(() => {});
  }, 6 * 3600_000).unref?.();

  function bearer(req) {
    const h = String(req.headers.authorization || "");
    const m = h.match(/^Bearer\s+([A-Za-z0-9_-]{40,100})$/);
    return m ? m[1] : null;
  }

  /** So'rov egasi: Bearer token (sayt), bo'lmasa Mini App / brauzer sessiyasi. Topilmasa null. */
  async function resolveUser(req) {
    const token = bearer(req);
    if (token) {
      const h = sha256(token);
      const c = cache.get(h);
      if (c && Date.now() - c.at < CACHE_MS) return c.user;
      await ready;
      const r = await pool.query(
        `UPDATE web_sessions SET last_seen_at = NOW()
          WHERE token_hash = $1 AND source = 'donat' AND revoked_at IS NULL AND expires_at > NOW()
          RETURNING user_json`,
        [h]
      );
      const user = r.rows[0]?.user_json || null;
      if (user) cache.set(h, { user, at: Date.now() });
      else cache.delete(h);
      return user;
    }
    if (fallbackUser) {
      try {
        return (await fallbackUser(req)) || null;
      } catch {
        return null;
      }
    }
    return null;
  }

  function register(app, { limiter } = {}) {
    const lim = limiter ? [limiter] : [];

    app.post("/api/donat/auth/start", ...lim, async (req, res) => {
      try {
        await ready;
        const rid = rnd(18); // 24 belgi
        const secret = rnd(32);
        const lang = ["uz", "ru", "en"].includes(req.body?.lang) ? req.body.lang : "uz";
        const ret = safeReturnUrl(req.body?.return_url, allowedHosts);
        await pool.query(
          `INSERT INTO donat_login_requests (rid, secret_hash, lang, return_url, expires_at)
           VALUES ($1, $2, $3, $4, NOW() + ($5 || ' minutes')::interval)`,
          [rid, sha256(secret), lang, ret, String(LOGIN_TTL_MIN)]
        );
        res.set("Cache-Control", "no-store");
        res.json({
          success: true,
          rid,
          secret,
          url: `https://t.me/${botUsername}?start=${DONAT_LOGIN_PREFIX}${rid}`,
          expires_in: LOGIN_TTL_MIN * 60,
        });
      } catch (e) {
        console.error("❌ /api/donat/auth/start:", e.message);
        res.status(500).json({ success: false, error: "Server xatosi" });
      }
    });

    app.post("/api/donat/auth/poll", async (req, res) => {
      try {
        await ready;
        res.set("Cache-Control", "no-store");
        const rid = String(req.body?.rid || "");
        const secret = String(req.body?.secret || "");
        if (!RID_RE.test(rid) || secret.length < 40 || secret.length > 60) return res.status(400).json({ success: false });
        // Tasdiqlangan va hali ishlatilmagan so'rov → sessiya (bir marta)
        const r = await pool.query(
          `UPDATE donat_login_requests SET used_at = NOW()
            WHERE rid = $1 AND secret_hash = $2 AND confirmed_at IS NOT NULL AND used_at IS NULL
              AND created_at > NOW() - INTERVAL '1 hour'
            RETURNING user_id, user_json`,
          [rid, sha256(secret)]
        );
        if (!r.rows.length) {
          const st = await pool.query(
            `SELECT expires_at > NOW() AS alive, used_at IS NOT NULL AS used FROM donat_login_requests WHERE rid = $1 AND secret_hash = $2`,
            [rid, sha256(secret)]
          );
          const row = st.rows[0];
          if (!row || row.used || !row.alive) return res.json({ success: true, state: "expired" });
          return res.json({ success: true, state: "pending" });
        }
        const user = r.rows[0].user_json;
        const token = rnd(40);
        await pool.query(
          `INSERT INTO web_sessions (token_hash, user_id, user_json, source, expires_at, user_agent)
           VALUES ($1, $2, $3, 'donat', NOW() + ($4 || ' days')::interval, $5)`,
          [sha256(token), user.id, JSON.stringify(user), String(SESSION_DAYS), String(req.headers["user-agent"] || "").slice(0, 300)]
        );
        res.json({ success: true, state: "ok", token, user: publicUser(user) });
      } catch (e) {
        console.error("❌ /api/donat/auth/poll:", e.message);
        res.status(500).json({ success: false });
      }
    });

    app.get("/api/donat/auth/me", async (req, res) => {
      res.set("Cache-Control", "no-store");
      const user = await resolveUser(req).catch(() => null);
      if (!user) return res.status(401).json({ success: false });
      res.json({ success: true, user: publicUser(user) });
    });

    app.post("/api/donat/auth/logout", async (req, res) => {
      const token = bearer(req);
      if (token) {
        const h = sha256(token);
        cache.delete(h);
        await pool.query(`UPDATE web_sessions SET revoked_at = NOW() WHERE token_hash = $1 AND source = 'donat'`, [h]).catch(() => {});
      }
      res.json({ success: true });
    });
  }

  return { resolveUser, register };
}

export const publicUser = (u) => (u ? { id: Number(u.id), username: u.username || null, first_name: u.first_name || null } : null);
