const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const PORT = Number(process.env.PROFIT_LICENSE_PORT || 8787);
const ADMIN_TOKEN = String(process.env.PROFIT_ADMIN_TOKEN || "profit-local-admin");
const SUPPORT_PHONE = String(process.env.PROFIT_SUPPORT_PHONE || "33984123591");
const DB_FILE = path.join(__dirname, "licenses.json");
const UI_FILE = path.join(__dirname, "index.html");

const TYPE_LABELS = {
  daily: "Diária",
  weekly: "Semanal",
  lifetime: "Vitalícia"
};

function readDb() {
  try {
    const value = JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
    if (value && Array.isArray(value.licenses)) return value;
  } catch (_) {}
  return { licenses: [] };
}

let db = readDb();

function persistDb() {
  const tmp = DB_FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), "utf8");
  fs.renameSync(tmp, DB_FILE);
}

function json(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Admin-Token",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(body);
}

function html(res) {
  const body = fs.readFileSync(UI_FILE);
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": body.length,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'"
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 1024 * 1024) {
        req.destroy();
        reject(new Error("payload_too_large"));
      }
    });
    req.on("end", () => {
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); }
      catch (_) { reject(new Error("invalid_json")); }
    });
    req.on("error", reject);
  });
}

function normalizeKey(value) {
  return String(value == null ? "" : value).trim().toUpperCase();
}

function hash(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function makeId() {
  return crypto.randomUUID();
}

function makeKey(type) {
  const code = type === "lifetime" ? "LIFE" : type === "weekly" ? "WEEK" : "DAY";
  const chunk = () => crypto.randomBytes(3).toString("hex").toUpperCase();
  return `PROF-${code}-${chunk()}-${chunk()}-${chunk()}`;
}

function expiresFor(type, startMs) {
  if (type === "lifetime") return null;
  const duration = type === "weekly" ? 7 : 1;
  return new Date(startMs + duration * 24 * 60 * 60 * 1000).toISOString();
}

function isExpired(record, nowMs = Date.now()) {
  return Boolean(record.expiresAt && new Date(record.expiresAt).getTime() <= nowMs);
}

function adminAuthorized(req) {
  const direct = String(req.headers["x-admin-token"] || "");
  const auth = String(req.headers.authorization || "");
  const bearer = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7) : "";
  return Boolean(ADMIN_TOKEN) && (direct === ADMIN_TOKEN || bearer === ADMIN_TOKEN);
}

function requireAdmin(req, res) {
  if (adminAuthorized(req)) return true;
  json(res, 401, { ok: false, error: "admin_unauthorized", message: "Token administrativo inválido." });
  return false;
}

function publicInvalid(record, reason, message) {
  return {
    valid: false,
    reason,
    message,
    expires_at: record ? record.expiresAt : null,
    activated_at: record ? record.activatedAt : null,
    status: record ? record.status : reason,
    license_type: "paid",
    lifetime: Boolean(record && record.type === "lifetime"),
    session_id: null,
    user_name: record ? record.userName || null : null,
    online_count: 0,
    plan: record ? record.type : null
  };
}

function publicValid(record, deviceId) {
  const deviceHash = hash(deviceId || "unknown");
  const sessionId = `profit_${record.id.slice(0, 8)}_${hash(record.keyHash + deviceHash).slice(0, 12)}`;
  return {
    valid: true,
    reason: null,
    message: `Licença ${TYPE_LABELS[record.type] || "ativa"} validada para o Profit.`,
    expires_at: record.expiresAt,
    activated_at: record.activatedAt,
    status: "active",
    license_type: "paid",
    lifetime: record.type === "lifetime",
    session_id: sessionId,
    user_name: record.userName || "Usuário Profit",
    online_count: 1,
    plan: record.type
  };
}

function maskedKey(record) {
  return `${record.keyPrefix}••••••${record.keyLast4}`;
}

function adminRecord(record) {
  const expired = isExpired(record);
  if (expired && record.status === "active") record.status = "expired";
  return {
    id: record.id,
    key: maskedKey(record),
    type: record.type,
    typeLabel: TYPE_LABELS[record.type],
    status: record.status,
    userName: record.userName || "",
    createdAt: record.createdAt,
    expiresAt: record.expiresAt,
    activatedAt: record.activatedAt,
    deviceBound: Boolean(record.deviceHash),
    devicePreview: record.devicePreview || null,
    revokedAt: record.revokedAt || null
  };
}

async function handle(req, res) {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Admin-Token"
    });
    return res.end();
  }

  const url = new URL(req.url, `http://${req.headers.host || "127.0.0.1"}`);
  const pathname = url.pathname.replace(/\/$/, "") || "/";

  if (req.method === "GET" && (pathname === "/" || pathname === "/admin")) return html(res);
  if (req.method === "GET" && pathname === "/api/health") {
    return json(res, 200, { ok: true, service: "profit-license-server", time: new Date().toISOString(), licenses: db.licenses.length });
  }

  if (req.method === "POST" && pathname === "/api/public/validate") {
    let body;
    try { body = await readBody(req); }
    catch (err) { return json(res, 400, publicInvalid(null, err.message, "Requisição inválida.")); }
    const key = normalizeKey(body.key);
    const deviceId = String(body.deviceId || "unknown");
    if (!key) return json(res, 200, publicInvalid(null, "not_found", "Digite uma chave de licença."));

    const record = db.licenses.find((item) => item.keyHash === hash(key));
    if (!record) return json(res, 200, publicInvalid(null, "not_found", "Chave inválida. Gere uma chave no painel Profit."));

    if (record.status === "revoked") return json(res, 200, publicInvalid(record, "revoked", "Esta licença foi revogada."));
    if (isExpired(record)) {
      if (record.status !== "expired") { record.status = "expired"; persistDb(); }
      return json(res, 200, publicInvalid(record, "expired", `Licença expirada. Fale com o suporte: ${SUPPORT_PHONE}.`));
    }

    const deviceHash = hash(deviceId);
    if (record.deviceHash && record.deviceHash !== deviceHash) {
      return json(res, 200, publicInvalid(record, "device_conflict", "Esta licença já está vinculada a outro dispositivo. Fale com o suporte para reset."));
    }
    if (!record.deviceHash) {
      record.deviceHash = deviceHash;
      record.devicePreview = deviceHash.slice(0, 10);
      record.activatedAt = new Date().toISOString();
      record.expiresAt = expiresFor(record.type, Date.now());
      persistDb();
    }
    return json(res, 200, publicValid(record, deviceId));
  }

  if (pathname.startsWith("/api/admin/")) {
    if (!requireAdmin(req, res)) return;

    if (req.method === "GET" && pathname === "/api/admin/licenses") {
      let changed = false;
      const licenses = db.licenses.map((record) => {
        if (record.status === "active" && isExpired(record)) { record.status = "expired"; changed = true; }
        return adminRecord(record);
      });
      if (changed) persistDb();
      return json(res, 200, { ok: true, licenses });
    }

    if (req.method === "POST" && pathname === "/api/admin/licenses") {
      let body;
      try { body = await readBody(req); }
      catch (_) { return json(res, 400, { ok: false, error: "invalid_json" }); }
      const type = String(body.type || "").toLowerCase();
      if (!Object.prototype.hasOwnProperty.call(TYPE_LABELS, type)) {
        return json(res, 400, { ok: false, error: "invalid_type", message: "Tipo deve ser daily, weekly ou lifetime." });
      }
      let key = makeKey(type);
      while (db.licenses.some((record) => record.keyHash === hash(key))) key = makeKey(type);
      const createdMs = Date.now();
      const record = {
        id: makeId(),
        keyHash: hash(key),
        keyPrefix: key.slice(0, 9),
        keyLast4: key.slice(-4),
        type,
        status: "active",
        userName: String(body.userName || "").trim().slice(0, 120),
        createdAt: new Date(createdMs).toISOString(),
        // Daily and weekly periods start when the key is first activated.
        expiresAt: null,
        activatedAt: null,
        deviceHash: null,
        devicePreview: null,
        revokedAt: null
      };
      db.licenses.unshift(record);
      persistDb();
      return json(res, 201, { ok: true, key, license: adminRecord(record) });
    }

    const action = pathname.match(/^\/api\/admin\/licenses\/([^/]+)\/(revoke|reset-device)$/);
    if (req.method === "POST" && action) {
      const identifier = decodeURIComponent(action[1]);
      const record = db.licenses.find((item) => item.id === identifier || item.keyHash === hash(normalizeKey(identifier)));
      if (!record) return json(res, 404, { ok: false, error: "not_found" });
      if (action[2] === "revoke") {
        record.status = "revoked";
        record.revokedAt = new Date().toISOString();
      } else {
        record.deviceHash = null;
        record.devicePreview = null;
        record.activatedAt = null;
        if (record.status === "device_conflict") record.status = "active";
      }
      persistDb();
      return json(res, 200, { ok: true, license: adminRecord(record) });
    }
  }

  return json(res, 404, { ok: false, error: "not_found" });
}

if (!fs.existsSync(DB_FILE)) persistDb();

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    console.error("[Profit License Server]", err);
    if (!res.headersSent) json(res, 500, { ok: false, error: "internal_error" });
    else res.end();
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[Profit License Server] painel: http://0.0.0.0:${PORT}/admin`);
  console.log(`[Profit License Server] token: ${ADMIN_TOKEN === "profit-local-admin" ? "profit-local-admin (padrão)" : "token personalizado"}`);
});
