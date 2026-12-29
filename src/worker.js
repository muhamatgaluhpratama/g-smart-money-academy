const SESSION_SECONDS = 60 * 60 * 24 * 7;
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
  });
}
function cookieValue(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  if (!match) return null;
  try { return decodeURIComponent(match[1]); } catch { return null; }
}
function setCookie(token, maxAge = SESSION_SECONDS) {
  return `gsmart_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}
async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}
async function passwordHash(password, saltHex) {
  const salt = saltHex ? Uint8Array.from(saltHex.match(/.{2}/g).map(x => parseInt(x, 16))) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 210000, hash: "SHA-256" }, key, 256);
  const hash = [...new Uint8Array(bits)].map(b => b.toString(16).padStart(2, "0")).join("");
  const saltOut = [...salt].map(b => b.toString(16).padStart(2, "0")).join("");
  return `${saltOut}:${hash}`;
}
async function verifyPassword(password, stored) {
  const [salt, expected] = stored.split(":");
  const computed = await passwordHash(password, salt);
  const actual = encoder.encode(computed.split(":")[1] || "");
  const wanted = encoder.encode(expected || "");
  if (actual.length !== wanted.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ wanted[i];
  return diff === 0;
}
async function readBody(request) {
  try {
    const raw = await request.text();
    if (encoder.encode(raw).byteLength > 16384) return {};
    return JSON.parse(raw);
  } catch { return {}; }
}
function validEmail(email) {
  return typeof email === "string" && email.length <= 190 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}
async function getUser(request, env) {
  const token = cookieValue(request, "gsmart_session");
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await env.DB.prepare(
    `SELECT users.id, users.email, users.role FROM sessions JOIN users ON users.id=sessions.user_id
     WHERE sessions.token_hash=? AND sessions.expires_at>?`
  ).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  return row || null;
}
async function requireUser(request, env) {
  const user = await getUser(request, env);
  return user;
}
async function api(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const mutating = ["POST", "PUT", "PATCH", "DELETE"].includes(request.method);
  if (mutating && request.headers.get("Origin") !== new URL(request.url).origin) {
    return json({ error: "Permintaan lintas situs ditolak. Muat ulang halaman lalu coba lagi." }, 403);
  }
  const length = Number(request.headers.get("Content-Length") || 0);
  if (length > 16384) return json({ error: "Ukuran permintaan terlalu besar." }, 413);

  if (path === "/api/health" && request.method === "GET") return json({ ok: true });

  if (path === "/api/register" && request.method === "POST") {
    const body = await readBody(request);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!validEmail(email) || password.length < 10 || password.length > 128) {
      return json({ error: "Gunakan email valid dan password 10–128 karakter." }, 400);
    }
    const existing = await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();
    if (existing) return json({ error: "Email sudah terdaftar. Silakan masuk." }, 409);
    const id = crypto.randomUUID();
    const role = email === String(env.ADMIN_EMAIL || "").trim().toLowerCase() ? "admin" : "student";
    const hash = await passwordHash(password);
    try {
      await env.DB.prepare("INSERT INTO users (id,email,password_hash,role) VALUES (?,?,?,?)")
        .bind(id, email, hash, role).run();
    } catch {
      return json({ error: "Akun gagal dibuat. Coba lagi." }, 400);
    }
    const token = [...crypto.getRandomValues(new Uint8Array(32))].map(b => b.toString(16).padStart(2, "0")).join("");
    const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
    await env.DB.prepare("INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)")
      .bind(await sha256(token), id, expires).run();
    return json({ user: { id, email, role } }, 201, { "set-cookie": setCookie(token) });
  }

  if (path === "/api/login" && request.method === "POST") {
    const body = await readBody(request);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!validEmail(email) || password.length > 128) return json({ error: "Email atau password tidak valid." }, 400);
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const bucket = await sha256(`${email}|${ip}`);
    const now = Math.floor(Date.now() / 1000);
    const attempts = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM auth_attempts WHERE bucket_hash=? AND attempted_at>?"
    ).bind(bucket, now - 900).first();
    if ((attempts?.total || 0) >= 8) {
      return json({ error: "Terlalu banyak percobaan masuk. Tunggu 15 menit sebelum mencoba lagi." }, 429, { "retry-after": "900" });
    }
    await env.DB.prepare("INSERT INTO auth_attempts (bucket_hash,attempted_at) VALUES (?,?)").bind(bucket, now).run();
    const user = await env.DB.prepare("SELECT id,email,password_hash,role FROM users WHERE email=?").bind(email).first();
    if (!user || !(await verifyPassword(password, user.password_hash))) {
      return json({ error: "Email atau password salah." }, 401);
    }
    await env.DB.prepare("DELETE FROM auth_attempts WHERE bucket_hash=?").bind(bucket).run();
    if (Math.random() < 0.05) await env.DB.prepare("DELETE FROM auth_attempts WHERE attempted_at<?").bind(now - 86400).run();
    const token = [...crypto.getRandomValues(new Uint8Array(32))].map(b => b.toString(16).padStart(2, "0")).join("");
    const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
    await env.DB.prepare("INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)")
      .bind(await sha256(token), user.id, expires).run();
    return json({ user: { id: user.id, email: user.email, role: user.role } }, 200, { "set-cookie": setCookie(token) });
  }

  if (path === "/api/logout" && request.method === "POST") {
    const token = cookieValue(request, "gsmart_session");
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
    return json({ ok: true }, 200, { "set-cookie": setCookie("", 0) });
  }

  if (path === "/api/me" && request.method === "GET") {
    const user = await getUser(request, env);
    return user ? json({ user }) : json({ user: null }, 401);
  }

  const user = await requireUser(request, env);
  if (!user) return json({ error: "Silakan masuk untuk melanjutkan." }, 401);

  if (path === "/api/progress" && request.method === "GET") {
    const rows = await env.DB.prepare("SELECT lesson_id,completed_at FROM progress WHERE user_id=?")
      .bind(user.id).all();
    return json({ items: rows.results || [] });
  }
  if (path === "/api/progress" && request.method === "POST") {
    const body = await readBody(request);
    const lessonId = String(body.lessonId || "").slice(0, 80);
    if (!/^[a-z0-9-]+$/.test(lessonId)) return json({ error: "Materi tidak valid." }, 400);
    await env.DB.prepare("INSERT OR IGNORE INTO progress (user_id,lesson_id) VALUES (?,?)").bind(user.id, lessonId).run();
    return json({ ok: true });
  }
  if (path === "/api/journal" && request.method === "GET") {
    const rows = await env.DB.prepare(
      "SELECT id,symbol,timeframe,bias,setup,notes,outcome,created_at FROM journal WHERE user_id=? ORDER BY created_at DESC LIMIT 100"
    ).bind(user.id).all();
    return json({ items: rows.results || [] });
  }
  if (path === "/api/journal" && request.method === "POST") {
    const body = await readBody(request);
    const fields = ["symbol","timeframe","bias","setup","notes","outcome"];
    const values = fields.map(k => String(body[k] || "").trim());
    if (!values[0] || !values[1] || !values[2] || !values[3] || values.some(v => v.length > 1200)) {
      return json({ error: "Lengkapi simbol, timeframe, bias, dan setup. Maksimum 1.200 karakter per kolom." }, 400);
    }
    const id = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO journal (id,user_id,symbol,timeframe,bias,setup,notes,outcome) VALUES (?,?,?,?,?,?,?,?)"
    ).bind(id, user.id, values[0], values[1], values[2], values[3], values[4], values[5] || "practice").run();
    return json({ ok: true, id }, 201);
  }
  if (path.startsWith("/api/journal/") && request.method === "DELETE") {
    const id = path.split("/").pop();
    await env.DB.prepare("DELETE FROM journal WHERE id=? AND user_id=?").bind(id, user.id).run();
    return json({ ok: true });
  }
  if (path === "/api/admin/users" && request.method === "GET") {
    if (user.role !== "admin") return json({ error: "Akses admin diperlukan." }, 403);
    const rows = await env.DB.prepare("SELECT id,email,role,created_at FROM users ORDER BY created_at DESC LIMIT 200").all();
    return json({ items: rows.results || [] });
  }
  return json({ error: "Endpoint tidak ditemukan." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const response = url.pathname.startsWith("/api/")
      ? await api(request, env)
      : await env.ASSETS.fetch(request);
    const headers = new Headers(response.headers);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    headers.set("X-Frame-Options", "SAMEORIGIN");
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  }
};
