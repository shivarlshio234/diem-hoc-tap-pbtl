const JSON_HEADERS = { "Content-Type": "application/json; charset=utf-8" };

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = (env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const allowOrigin = allowed.includes(origin) ? origin : allowed[0] || "*";
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,Authorization",
    "Vary": "Origin",
  };
}

function jsonResponse(request, env, status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...JSON_HEADERS, ...corsHeaders(request, env) },
  });
}

function normalizePhone(raw) {
  const cleaned = String(raw || "").replace(/[^\d+]/g, "");
  if (!cleaned) return "";
  if (cleaned.startsWith("+")) return cleaned;
  if (cleaned.startsWith("0")) return "+84" + cleaned.slice(1);
  return "+" + cleaned;
}

function toEsmsPhone(normalizedPhone) {
  const digits = String(normalizedPhone || "").replace(/\D/g, "");
  if (digits.startsWith("84")) return "0" + digits.slice(2);
  return digits;
}

function normalizeDomain(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split(":")[0]
    .replace(/^\.+|\.+$/g, "");
}

async function sha256Hex(input) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function signToken(payloadObj, secret) {
  const data = btoa(JSON.stringify(payloadObj));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  const sig = btoa(String.fromCharCode(...new Uint8Array(sigBuf)));
  return `${data}.${sig}`;
}

async function verifyToken(token, secret) {
  if (!token || !secret || !token.includes(".")) return null;
  const [data, sig] = token.split(".", 2);
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const sigBytes = Uint8Array.from(atob(sig), (c) => c.charCodeAt(0));
  const valid = await crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(data));
  if (!valid) return null;
  const payload = JSON.parse(atob(data));
  if (!payload.exp || Date.now() > payload.exp) return null;
  return payload;
}

async function sendSmsEsms(env, toPhone, code, ttlSeconds) {
  if (!env.ESMS_API_KEY || !env.ESMS_SECRET_KEY) {
    return { delivered: false, mode: "dry_run" };
  }

  const smsType = String(env.ESMS_SMS_TYPE || "2");
  const brandname = (env.ESMS_BRANDNAME || "").trim();
  const content = `${code} la ma xac minh dang nhap Admin (hieu luc ${Math.ceil(ttlSeconds / 60)} phut).`;

  const payload = {
    ApiKey: env.ESMS_API_KEY,
    SecretKey: env.ESMS_SECRET_KEY,
    Phone: toEsmsPhone(toPhone),
    Content: content,
    SmsType: smsType,
    IsUnicode: "0",
    Sandbox: env.ESMS_SANDBOX === "1" ? "1" : "0",
  };
  if (brandname) payload.Brandname = brandname;

  const res = await fetch(
    "https://rest.esms.vn/MainService.svc/json/SendMultipleMessage_V4_post_json",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }
  );

  const data = await res.json().catch(() => ({}));
  if (!res.ok || String(data.CodeResult) !== "100") {
    throw new Error(`eSMS error ${data.CodeResult || res.status}: ${data.ErrorMessage || "Unknown"}`);
  }

  return { delivered: true, mode: "esms", smsId: data.SMSID || null };
}

async function syncCloudflareWafList(env, domains) {
  if (!env.CF_ACCOUNT_ID || !env.CF_WAF_LIST_ID || !env.CF_API_TOKEN) {
    return { synced: false, reason: "missing_cf_list_env" };
  }
  const base = `https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}/rules/lists/${env.CF_WAF_LIST_ID}`;
  const headers = {
    Authorization: `Bearer ${env.CF_API_TOKEN}`,
    "Content-Type": "application/json",
  };
  const items = domains.slice(0, 1000).map((hostname) => ({
    value: hostname,
    comment: "Synced from admin WAF panel",
  }));

  const res = await fetch(`${base}/items`, {
    method: "PUT",
    headers,
    body: JSON.stringify(items),
  });
  const data = await res.json();
  if (!res.ok || data.success === false) {
    throw new Error(`CF list sync failed: ${JSON.stringify(data.errors || data)}`);
  }
  return { synced: true, count: items.length };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    const url = new URL(request.url);

    try {
      // 1. Gửi OTP qua eSMS.vn
      if (request.method === "POST" && url.pathname === "/send-otp") {
        const { phone, purpose = "admin_login" } = await request.json();
        const normalized = normalizePhone(phone);
        if (!normalized || normalized.length < 10) {
          return jsonResponse(request, env, 400, { ok: false, error: "Số điện thoại không hợp lệ." });
        }

        const allowlist = (env.ALLOWED_ADMIN_PHONES || "")
          .split(",")
          .map((p) => normalizePhone(p))
          .filter(Boolean);
        if (allowlist.length && !allowlist.includes(normalized)) {
          return jsonResponse(request, env, 403, { ok: false, error: "Số điện thoại không thuộc quyền admin." });
        }

        // Giới hạn tần suất: tối đa 5 lần gửi OTP mỗi 10 phút cho mỗi SĐT
        const rlKey = `rl:otp:${normalized}`;
        const prevCount = Number((await env.AUTH_KV.get(rlKey)) || "0");
        if (prevCount >= 5) {
          return jsonResponse(request, env, 429, { ok: false, error: "Quá nhiều yêu cầu OTP. Vui lòng thử lại sau." });
        }
        await env.AUTH_KV.put(rlKey, String(prevCount + 1), { expirationTtl: 600 });

        const ttl = Math.max(60, Math.min(600, Number(env.OTP_TTL_SECONDS || "180")));
        const code = String(Math.floor(100000 + Math.random() * 900000));
        const codeHash = await sha256Hex(`${normalized}:${code}:${purpose}`);

        await env.AUTH_KV.put(
          `otp:${purpose}:${normalized}`,
          JSON.stringify({ codeHash, attempts: 0 }),
          { expirationTtl: ttl }
        );

        const sms = await sendSmsEsms(env, normalized, code, ttl);
        return jsonResponse(request, env, 200, {
          ok: true,
          expiresInSec: ttl,
          delivered: sms.delivered,
          mode: sms.mode,
          smsId: sms.smsId || null,
        });
      }

      // 2. Xác thực OTP và cấp token Admin
      if (request.method === "POST" && url.pathname === "/verify-otp") {
        const { phone, otp, purpose = "admin_login" } = await request.json();
        const normalized = normalizePhone(phone);
        const key = `otp:${purpose}:${normalized}`;
        const raw = await env.AUTH_KV.get(key);
        if (!raw) {
          return jsonResponse(request, env, 400, { ok: false, error: "OTP đã hết hạn hoặc không tồn tại." });
        }

        const record = JSON.parse(raw);
        if (record.attempts >= 5) {
          await env.AUTH_KV.delete(key);
          return jsonResponse(request, env, 429, { ok: false, error: "Nhập sai OTP quá số lần cho phép." });
        }

        const expected = await sha256Hex(`${normalized}:${String(otp || "").trim()}:${purpose}`);
        if (expected !== record.codeHash) {
          record.attempts += 1;
          await env.AUTH_KV.put(key, JSON.stringify(record), { expirationTtl: 180 });
          return jsonResponse(request, env, 401, { ok: false, error: "Mã OTP không hợp lệ." });
        }

        await env.AUTH_KV.delete(key);
        const secret = env.SESSION_HMAC_SECRET || "dev-secret-change-me";
        const exp = Date.now() + 12 * 60 * 60 * 1000;
        const token = await signToken({ role: "admin", phone: normalized, exp }, secret);
        return jsonResponse(request, env, 200, { ok: true, token, expiresAt: exp });
      }

      // 3. Đồng bộ danh sách tên miền chặn lên KV & Cloudflare WAF List
      if (request.method === "POST" && url.pathname === "/sync-waf") {
        const authHeader = request.headers.get("Authorization") || "";
        const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
        const secret = env.SESSION_HMAC_SECRET || "dev-secret-change-me";
        const session = await verifyToken(bearer, secret);
        const validSyncSecret = env.SYNC_SECRET && bearer === env.SYNC_SECRET;

        if (!session && !validSyncSecret) {
          return jsonResponse(request, env, 401, { ok: false, error: "Yêu cầu xác thực quyền Admin." });
        }

        const payload = await request.json();
        const mode = ["block_strict", "managed_challenge", "monitor"].includes(payload.mode)
          ? payload.mode
          : "block_strict";
        const domains = [...new Set((payload.domains || []).map(normalizeDomain).filter((d) => d.includes(".")))];

        const state = {
          mode,
          domains,
          updatedAt: new Date().toISOString(),
          updatedBy: session?.phone || "sync_secret",
        };
        await env.AUTH_KV.put("waf:blocked_domains", JSON.stringify(state));

        const cfList = await syncCloudflareWafList(env, domains);
        return jsonResponse(request, env, 200, {
          ok: true,
          count: domains.length,
          mode,
          cfList,
        });
      }

      // 4. Lấy danh sách tên miền đang bị chặn
      if (request.method === "GET" && url.pathname === "/blocked-domains") {
        const raw = await env.AUTH_KV.get("waf:blocked_domains");
        const state = raw ? JSON.parse(raw) : { mode: "block_strict", domains: [], updatedAt: null };
        return jsonResponse(request, env, 200, { ok: true, ...state });
      }

      return jsonResponse(request, env, 404, { ok: false, error: "Không tìm thấy đường dẫn." });
    } catch (err) {
      return jsonResponse(request, env, 500, { ok: false, error: err.message || "Lỗi hệ thống." });
    }
  },
};
