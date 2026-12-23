// 織界者 FCM 推播 Edge Function（Supabase）
// 部署：supabase functions deploy send-push（Verify JWT 保持開啟）
// 必要 secret（不要寫進原始碼/GitHub）：FCM_SERVICE_ACCOUNT_JSON = Firebase 私鑰 JSON 全文
// 觸發：Database Webhook 監聽 public.notifications INSERT → POST 本函式，
//       或手動 POST {user_id,title,body} / {topic:'worldweaver_updates',title,body}
//
// 2.1.4 修 500：
// 1) 作者驗證先以呼叫者自己的登入 token 呼叫 rpc is_app_author()
//    （該函式只 grant 給 authenticated，service_role 呼叫會 permission denied）；
//    再退回 service_role 查 profiles.is_author。
// 2) FCM 私鑰容錯：secret 多包一層引號、private_key 含字面 \n 都能解析；
//    格式不對回 code=secret_invalid 明確訊息，不再裸 500。
// 3) 所有失敗帶 code（token_expired/no_uid/not_author/profile_query/
//    secret_invalid/fcm_auth/fcm_send），前端可顯示原因。
// 4) 全域通知優先直送 push_tokens 已註冊裝置，無 token 時才退回主題，避免重複。
//
// 2.5.0：
// 5) 每次發送結果寫入 public.push_logs（成功/失敗台數與原因），作者管理可查看；
//    寫紀錄失敗不影響推播本身（best-effort，需先執行 worldweaver-2.5.0-stable.sql）。
// 6) 測試推播：POST {test:true,title,body} 只發給呼叫者自己已註冊裝置（僅作者）。
import { createClient } from "jsr:@supabase/supabase-js@2";

const PROJECT_ID = "worldweaver-d58ce";
const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
function json(body: unknown, status = 200) {
  return Response.json(body, { status, headers: corsHeaders });
}
function fail(code: string, error: string, status: number) {
  return json({ ok: false, code, error, status }, status);
}

function parseServiceAccount(raw: string): any {
  let v: any = raw.trim();
  for (let i = 0; i < 2 && typeof v === "string"; i++) {
    try { v = JSON.parse(v); } catch { break; }
  }
  if (!v || typeof v !== "object" || !v.client_email || !v.private_key) {
    throw Object.assign(new Error("FCM_SERVICE_ACCOUNT_JSON 格式不正確（缺 client_email/private_key），請重新貼上 Firebase 私鑰 JSON 全文"),
      { code: "secret_invalid" });
  }
  v.private_key = String(v.private_key).replace(/\\n/g, "\n");
  return v;
}

async function fcmAccessToken(sa: any): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const enc = (o: any) => btoa(JSON.stringify(o)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const unsigned = enc({ alg: "RS256", typ: "JWT" }) + "." + enc({
    iss: sa.client_email, scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600,
  });
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("pkcs8",
      Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s/g, "")),
        (c) => c.charCodeAt(0)),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  } catch (e) {
    throw Object.assign(new Error("FCM 私鑰無法解析，請確認 secret 貼的是完整私鑰 JSON：" + String(e)),
      { code: "secret_invalid" });
  }
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key,
    new TextEncoder().encode(unsigned)));
  let sigBin = "";
  for (const b of sig) sigBin += String.fromCharCode(b);
  const jwt = unsigned + "." + btoa(sigBin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: jwt }),
  });
  const j = await r.json().catch(() => ({}));
  if (!j.access_token) {
    throw Object.assign(new Error("FCM 授權失敗（HTTP " + r.status + "）：" +
      (j.error_description || j.error || "unknown")), { code: "fcm_auth" });
  }
  return j.access_token;
}

async function sendFcm(accessToken: string, message: any) {
  const r = await fetch(`https://fcm.googleapis.com/v1/projects/${PROJECT_ID}/messages:send`, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ message }),
  });
  return { status: r.status, body: await r.text() };
}

function jwtPayload(token: string): any | null {
  try {
    const part = token.split(".")[1] || "";
    return JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/")
      .padEnd(Math.ceil(part.length / 4) * 4, "=")));
  } catch { return null; }
}

// 全域推播只允許作者或 service_role。回傳 null 通過，否則錯誤 Response。
async function checkAuthor(req: Request): Promise<Response | null> {
  const auth = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  const payload = jwtPayload(auth);
  if (serviceKey && auth === serviceKey) return null;
  if (payload?.role === "service_role") return null;
  if (!auth) return fail("no_uid", "未帶登入憑證，請重新登入後再發", 401);
  if (payload?.exp && payload.exp * 1000 < Date.now())
    return fail("token_expired", "登入憑證已過期，請重新登入後再發", 401);

  const url = Deno.env.get("SUPABASE_URL")!;
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY") || "";
  if (anonKey) {
    try {
      const asUser = createClient(url, anonKey, {
        global: { headers: { Authorization: `Bearer ${auth}` } },
      });
      const { data, error } = await asUser.rpc("is_app_author");
      if (!error && data === true) return null;
      if (!error && data === false) return fail("not_author", "只有作者可以發全域推播", 403);
    } catch { /* 退回查詢 */ }
  }
  const uid = payload?.sub ? String(payload.sub) : null;
  if (!uid) return fail("no_uid", "無法確認登入身分，請重新登入後再發", 401);
  if (!serviceKey) return fail("profile_query", "後端 service key 未設定", 500);
  const supa = createClient(url, serviceKey);
  const { data: prof, error: profErr } = await supa.from("profiles")
    .select("is_author").eq("user_id", uid).maybeSingle();
  if (profErr) return fail("profile_query", "作者身分查詢失敗：" + profErr.message, 500);
  if (!prof?.is_author) return fail("not_author", "只有作者可以發全域推播", 403);
  return null;
}

// 2.5.0 推播紀錄（best-effort，失敗不影響回應）
async function logPush(kind: string, targetUserId: string | null, title: string,
    ok: boolean, sent: number, failed: number, detail: string) {
  try {
    const url = Deno.env.get("SUPABASE_URL");
    const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !key) return;
    const supa = createClient(url, key);
    await supa.from("push_logs").insert({
      kind, target_user_id: targetUserId, title: String(title || "").slice(0, 120),
      ok, sent, failed, detail: String(detail || "").slice(0, 300),
    });
  } catch { /* push_logs 未建表時靜默 */ }
}
function callerUid(req: Request): string | null {
  const auth = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
  const payload = jwtPayload(auth);
  return payload?.sub ? String(payload.sub) : null;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return fail("method", "method not allowed", 405);
  try {
    const payload = await req.json().catch(() => ({}));
    const rec = payload.record || payload.new || payload;
    const userId = rec.user_id;
    const topic = payload.topic;
    const type = rec.type || "";
    const actor = rec.actor_name || "有人";
    const title = payload.title || (type === "mention" ? `${actor} @ 提及了你`
      : type === "comment" ? `${actor} 留言了你的貼文`
      : type === "like" ? `${actor} 按讚了你的貼文`
      : type === "friend_request" ? `${actor} 送了好友申請`
      : type === "friend_accept" ? `${actor} 接受了你的好友申請` : "織界者通知");
    const body = payload.body || String(rec.body || "點按查看").slice(0, 120);
    const data = { post_id: String(rec.post_id || ""), type: String(type),
      open: rec.post_id ? `post:${rec.post_id}` : "notifs" };
    const notif = { title, body };
    const android = { priority: "high", notification: { channel_id: "worldweaver_social" } };

    const isTest = payload.test === true;
    const testUid = isTest ? callerUid(req) : null;
    if (topic || isTest) {
      const denied = await checkAuthor(req);
      if (denied) return denied;
      if (isTest && !testUid) return fail("no_uid", "無法確認登入身分，請重新登入後再測", 401);
    } else if (!userId) {
      return fail("missing_target", "missing user_id/topic", 400);
    }

    const saJson = Deno.env.get("FCM_SERVICE_ACCOUNT_JSON");
    if (!saJson) return fail("secret_invalid", "FCM_SERVICE_ACCOUNT_JSON secret 未設定", 500);
    const accessToken = await fcmAccessToken(parseServiceAccount(saJson));

    const supa = createClient(Deno.env.get("SUPABASE_URL")!,
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

    if (topic) {
      const { data: rows, error: tokErr } = await supa.from("push_tokens").select("token");
      if (tokErr) return fail("token_query", "推播裝置查詢失敗：" + tokErr.message, 500);
      const tokens = [...new Set((rows || []).map((r: any) => r.token).filter(Boolean))];
      if (!tokens.length) {
        const res = await sendFcm(accessToken, { topic, notification: notif, data, android });
        if (res.status !== 200) {
          await logPush("topic", null, title, false, 0, 1, "FCM 主題發送失敗 HTTP " + res.status);
          return fail("fcm_send", "FCM 主題發送失敗（HTTP " + res.status + "）：" + res.body.slice(0, 200), 502);
        }
        await logPush("topic", null, title, true, 1, 0, "via topic（無已註冊裝置）");
        return json({ ok: true, via: "topic", sent: 1 });
      }
      const results: number[] = [];
      for (const token of tokens) {
        const res = await sendFcm(accessToken, { token, notification: notif, data, android });
        results.push(res.status);
        if (res.status === 404 || /UNREGISTERED|INVALID_ARGUMENT/.test(res.body))
          await supa.from("push_tokens").delete().eq("token", token);
      }
      const sent = results.filter((s) => s === 200).length;
      await logPush("topic", null, title, sent > 0, sent, results.length - sent,
        "裝置回應：" + results.join(","));
      if (!sent) return fail("fcm_send", "FCM 發送失敗，裝置回應：" + results.join(","), 502);
      return json({ ok: true, via: "tokens", sent, results });
    }

    const targetUid = isTest ? testUid : userId;
    const { data: rows } = await supa.from("push_tokens").select("token").eq("user_id", targetUid);
    const results: number[] = [];
    for (const row of rows || []) {
      const res = await sendFcm(accessToken, { token: row.token, notification: notif, data, android });
      results.push(res.status);
      if (res.status === 404 || /UNREGISTERED|INVALID_ARGUMENT/.test(res.body))
        await supa.from("push_tokens").delete().eq("token", row.token);
    }
    const sentCount = results.filter((s) => s === 200).length;
    await logPush(isTest ? "test" : "user", targetUid, title,
      sentCount > 0, sentCount, results.length - sentCount,
      results.length ? "裝置回應：" + results.join(",") : "沒有已註冊裝置");
    return json({ ok: true, sent: sentCount, results });
  } catch (e: any) {
    const code = e?.code || "internal";
    const status = code === "secret_invalid" || code === "fcm_auth" ? 502 : 500;
    return fail(code, String(e?.message || e), status);
  }
});
