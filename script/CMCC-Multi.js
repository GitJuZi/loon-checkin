// 中国移动签到（多号版）for Loon，v3.0。
// 每次运行用抓取的登录模板现签新会话（无保活），签到领奖后复用同一会话做
// AI豆任务、话费券兑换（5→2→1.5→1 元，0.5 元档和充值加赠券跳过，兑换不可逆）、
// AI豆苗、评价奖励、周三充值日拼图、福利活动（周六游戏中心/短剧/玩游戏赢话费）、
// 日日领好礼、周周有好礼。附加模块失败不影响签到结果。
// 定时：每天 00:01/00:11 拆分各跑一号（slot0/slot1），手动运行只跑一个未跑的号；
// 周六 12:05（draw）只跑福利活动抽奖，两号同轮。全量每天每号最多一次，抽奖不限。
// 模板在 App 冷启动登录时自动抓取（一键/验证码），按号码分别存本地，约 30 天有效，
// 退出/重登后冷启动 App 重新抓取。接口流程参考 mli84/cmcc-auto-checkin。
// 注：少数服务端匹配串写成 unicode 转义，因为服务端返回中文。

const BASE = "https://wx.10086.cn";
const MINT_URL = "https://client.app.coc.10086.cn/biz-orange/LN/uamonekeylogin/autoLogin";
const TEMPLATES_KEY = "cmcc_session_templates_multi_v1";
const LEGACY_TEMPLATE_KEY = "cmcc_session_template_v2";
const LAST_FULL_KEY = "cmcc_last_full_run_multi";
const ACTIVITY_ID = "1021122301";
const CHANNEL_ID = "P00000109876";
const WEB_UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) " +
  "AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148/wkwebview leadeon/12.5.2/CMCCIT";
const APP_UA = "ChinaMobile/12.5.5 (iPhone; iOS 26.7.1; Scale/3.00)";
const SALT = "Leadeon/SecurityOrganization";
const REQ_KEY = "tVkdaRWRY0ZkV1Vr", REQ_IV = "VjFSQ1ZtVkQxRTlQ";
const RESP_KEY = "RYV0hCV1lV25KYVJ";
const TOK_KEY = "bAIgvwAuA4tbDr9d", TOK_IV = "9791027341711819";

function log(m) { console.log("[中国移动] " + m); }
function notify(t, b) { try { $notification.post(t, "", b || ""); } catch (e) {} }
function parseJson(t) { try { return JSON.parse(t); } catch (e) { return null; } }
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
function todayStr() {
  const d = new Date();
  return "" + d.getFullYear() + String(d.getMonth() + 1).padStart(2, "0") + String(d.getDate()).padStart(2, "0");
}

// ---------- encoding / crypto ----------
function strBytes(s) { const a = []; for (let i = 0; i < s.length; i++) { let c = s.charCodeAt(i); if (c < 128) a.push(c); else if (c < 2048) { a.push(192 | (c >> 6), 128 | (c & 63)); } else { a.push(224 | (c >> 12), 128 | ((c >> 6) & 63), 128 | (c & 63)); } } return new Uint8Array(a); }
function bytesStr(b) { let s = ""; for (let i = 0; i < b.length;) { const c = b[i++]; if (c < 128) s += String.fromCharCode(c); else if (c > 191 && c < 224) s += String.fromCharCode(((c & 31) << 6) | (b[i++] & 63)); else s += String.fromCharCode(((c & 15) << 12) | ((b[i++] & 63) << 6) | (b[i++] & 63)); } return s; }
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function b64enc(bytes) { let s = ""; for (let i = 0; i < bytes.length; i += 3) { const a = bytes[i], b = bytes[i + 1], c = bytes[i + 2]; s += B64[a >> 2] + B64[((a & 3) << 4) | ((b || 0) >> 4)] + (b === undefined ? "=" : B64[((b & 15) << 2) | ((c || 0) >> 6)]) + (c === undefined ? "=" : B64[c & 63]); } return s; }
function b64dec(s) { s = String(s).replace(/[^A-Za-z0-9+/=]/g, ""); const a = []; for (let i = 0; i < s.length; i += 4) { const n = [0, 1, 2, 3].map((j) => { const ch = s[i + j]; return ch === "=" || ch === undefined ? 0 : B64.indexOf(ch); }); a.push((n[0] << 2) | (n[1] >> 4)); if (s[i + 2] !== "=" && s[i + 2] !== undefined) a.push(((n[1] & 15) << 4) | (n[2] >> 2)); if (s[i + 3] !== "=" && s[i + 3] !== undefined) a.push(((n[2] & 3) << 6) | n[3]); } return new Uint8Array(a); }
function aesEnc(plain, key, iv) { return $crypto.aes.encrypt(strBytes(plain), { mode: "cbc", key: strBytes(key), iv: strBytes(iv), padding: "pkcs7" }).ciphertext; }
function aesDec(bytes, key, iv) { return bytesStr($crypto.aes.decrypt(bytes, { mode: "cbc", key: strBytes(key), iv: strBytes(iv), padding: "pkcs7" })); }

// MD5 (pure JS; Loon has no built-in md5)
function md5(input) {
  const bytes = Array.from(strBytes(input));
  const origLen = bytes.length;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  const bitLen = origLen * 8;
  for (let i = 0; i < 8; i++) bytes.push(Math.floor(bitLen / Math.pow(2, 8 * i)) & 0xff);
  const S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  const K = [];
  for (let i = 0; i < 64; i++) K.push(Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296));
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  const rotl = (x, c) => ((x << c) | (x >>> (32 - c))) >>> 0;
  for (let off = 0; off < bytes.length; off += 64) {
    const M = [];
    for (let i = 0; i < 16; i++) M.push((bytes[off + i * 4] | (bytes[off + i * 4 + 1] << 8) | (bytes[off + i * 4 + 2] << 16) | (bytes[off + i * 4 + 3] << 24)) >>> 0);
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + K[i] + M[g]) >>> 0;
      A = D; D = C; C = B;
      B = (B + rotl(F, S[i])) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  return [a0, b0, c0, d0].map((n) => [0, 8, 16, 24].map((sh) => ((n >>> sh) & 0xff).toString(16).padStart(2, "0")).join("")).join("");
}

// ---------- HTTP ----------
function httpOnce(method, url, headers, body) {
  return new Promise((resolve, reject) => {
    const opts = { url, headers: headers || {}, timeout: 30000, node: "DIRECT", "auto-cookie": false, "auto-redirect": false };
    if (body != null) opts.body = body;
    $httpClient[method](opts, (error, response, data) => {
      if (error) reject(new Error(String(error)));
      else resolve({ status: response ? response.status : 0, headers: (response && response.headers) || {}, body: data || "" });
    });
  });
}
async function http(method, url, headers, body) {
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    try { return await httpOnce(method, url, headers, body); }
    catch (e) {
      lastErr = e;
      if (!/timeout/i.test(String(e && e.message || e))) throw e;
      await new Promise((r) => setTimeout(r, 5000));
    }
  }
  throw lastErr;
}
function headerVal(headers, name) {
  for (const k of Object.keys(headers || {})) if (k.toLowerCase() === name) return headers[k];
  return "";
}

// ---------- template storage (multi account, keyed by full number hash) ----------
function telHash(tel) { return md5(String(tel)).slice(0, 16); }
function loadTemplates() {
  const map = parseJson($persistentStore.read(TEMPLATES_KEY) || "") || {};
  const legacy = parseJson($persistentStore.read(LEGACY_TEMPLATE_KEY) || "");
  if (legacy && legacy.xk && legacy.tel && !map[telHash(legacy.tel)]) {
    map[telHash(legacy.tel)] = legacy;
  }
  return Object.keys(map).map((k) => map[k]).filter((t) => t && t.xk && t.tel);
}
function saveTemplate(tpl) {
  const map = parseJson($persistentStore.read(TEMPLATES_KEY) || "") || {};
  const key = telHash(tpl.tel);
  const prevXk = map[key] ? map[key].xk : "";
  map[key] = tpl;
  $persistentStore.write(JSON.stringify(map), TEMPLATES_KEY);
  return prevXk !== tpl.xk;
}

// ---------- template capture (one-key and SMS-code login) ----------
function captureTemplate() {
  const body = typeof $request !== "undefined" ? $request.body : "";
  if (!body) { $done({}); return; }
  let plain = null;
  try { plain = aesDec(b64dec(body), REQ_KEY, REQ_IV); } catch (e) {}
  const tpl = plain ? parseJson(plain) : null;
  if (!tpl || !tpl.xk || !tpl.tel) { log("解密后的请求体没有 xk/tel，跳过抓取"); $done({}); return; }
  if (String(tpl.tel).slice(-4) === "9999" && String(tpl.prov) === "100") {
    log("匿名占位模板，跳过抓取"); $done({}); return;
  }
  tpl._loginPath = $request.url.indexOf("uamrandcodelogin") >= 0
    ? "/biz-orange/LN/uamrandcodelogin/autoLogin"
    : "/biz-orange/LN/uamonekeylogin/autoLogin";
  const changed = saveTemplate(tpl);
  const count = loadTemplates().length;
  if (changed) {
    notify("中国移动模板已更新（多号）",
      "尾号" + String(tpl.tel).slice(-4) + "，通过" +
      (tpl._loginPath.indexOf("randcode") >= 0 ? "验证码登录" : "一键登录") +
      "抓取。已保存 " + count + " 个号码，每天 00:01/00:11 拆分签到。");
  }
  log("模板" + (changed ? "已更新" : "未变化") + "，尾号" + String(tpl.tel).slice(-4) + "，号码数 " + count);
  $done({});
}

// ---------- mint a fresh session ----------
async function mintCookie(tpl) {
  const plain = JSON.stringify(tpl);
  const jsid = "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
  });
  const cookie = "JSESSIONID=" + jsid + "; UID=placeholder";
  const ts = String(Date.now());
  const nonce = String(10000000 + Math.floor(Math.random() * 90000000));
  const path = tpl._loginPath || "/biz-orange/LN/uamonekeylogin/autoLogin";
  const mintUrl = "https://client.app.coc.10086.cn" + path;
  const token = b64enc(aesEnc(tpl.xk + "_" + path + "_" + ts + "_" + nonce, TOK_KEY, TOK_IV));
  const headers = {
    "x-qen": "14",
    Accept: "*/*",
    xs: md5(mintUrl + "_" + plain + "_" + SALT),
    "x-sign": md5(token + "_" + ts + "_" + nonce + "_" + jsid),
    "x-nonce": nonce,
    "x-token": token,
    "Accept-Encoding": "deflate",
    "Content-Type": "application/Json",
    "x-time": ts,
    "User-Agent": APP_UA,
    Cookie: cookie,
  };
  const r = await http("post", mintUrl, headers, b64enc(aesEnc(plain, REQ_KEY, REQ_IV)));
  if (r.status === 403) throw new Error("现签网关返回 403，模板可能已失效，冷启动 App 重新抓取");
  let resp = null;
  try { resp = parseJson(aesDec(b64dec(r.body), RESP_KEY, REQ_IV)); } catch (e) {}
  if (!resp) throw new Error("现签响应解密失败（HTTP " + r.status + ")");
  if (String(resp.retCode) !== "000000") {
    const code = String(resp.retCode);
    let hint = resp.retDesc || "";
    if (code === "213245") hint += "（票据已过期，在 App 重新登录后冷启动重新抓取模板）";
    if (code === "214100" || code === "214103") hint += "（触发风控，停用脚本，在 App 完成验证，至少等一天）";
    throw new Error("现签失败 " + code + " " + hint);
  }
  const setCookie = headerVal(r.headers, "set-cookie");
  const joined = Array.isArray(setCookie) ? setCookie.join("; ") : String(setCookie || "");
  if (joined.indexOf("JSESSIONID=") < 0) throw new Error("现签成功但响应没有新的会话 Cookie");
  return joined;
}

// ---------- check-in ----------
async function exchangeSession(appToken, tpl, actUrl) {
  actUrl = actUrl || BASE + "/qwhdhub/qwhdmark/" + ACTIVITY_ID + "?channelId=" + CHANNEL_ID;
  const loginResp = await http("get", BASE + "/qwhdsso/login?dlwmh=true&actUrl=" + encodeURIComponent(actUrl),
    { "user-agent": WEB_UA, "accept-language": "zh-CN,zh-Hans;q=0.9" });
  const m = String(loginResp.body).match(/loginPath\s*=\s*'([^']+)'/);
  if (!m) throw new Error("登录页没有返回 sid，SSO 入口可能已变更");
  const loginUrl = m[1].indexOf("/qwhdsso") === 0 ? BASE + m[1] : BASE + "/qwhdsso" + m[1];
  const body = {
    provinceCode: tpl.prov || "",
    cityCode: tpl.city || "",
    userCheckId: parseInt(String(tpl.tel), 10).toString(16),
    carrierOperator: "002",
    appVersionCode: "12.5.2",
    took: 120 + Math.floor(Math.random() * 781),
    jwtToken: null,
    token: appToken,
  };
  const r = await http("post", loginUrl,
    { "user-agent": WEB_UA, "content-type": "application/json;charset=UTF-8" }, JSON.stringify(body));
  const resp = parseJson(r.body) || {};
  if (resp.code !== "SUCCESS") throw new Error("appTokenLogin 失败：" + (resp.code || "?") + " " + (resp.msg || ""));
  const data = resp.data || {};
  if (!data.url || data.url.indexOf(BASE) !== 0) throw new Error("没有返回活动页地址");
  const page = await http("get", data.url, { "user-agent": WEB_UA, "accept-language": "zh-CN,zh-Hans;q=0.9" });
  const sc = headerVal(page.headers, "set-cookie");
  const joined = Array.isArray(sc) ? sc.join(", ") : String(sc || "");
  const cm = joined.match(/([A-Za-z0-9_]*SESSION_TOKEN)=([^;,\s]+)/i);
  if (!cm) throw new Error("没有拿到活动会话令牌");
  return { cookie: cm[1] + "=" + cm[2], referer: data.url };
}

function apiHeaders(session) {
  return {
    accept: "*/*",
    "content-type": "application/json;charset=UTF-8",
    origin: BASE,
    referer: session.referer,
    "login-check": "1",
    "x-requested-with": "XMLHttpRequest",
    "user-agent": WEB_UA,
    "accept-language": "zh-CN,zh-Hans;q=0.9",
    cookie: session.cookie,
  };
}
async function markStatus(session) {
  let resp = {};
  for (let attempt = 0; attempt < 3; attempt++) {
    const r = await http("post", BASE + "/qwhdhub/api/mark/mark31/markstatus", apiHeaders(session), "{}");
    resp = parseJson(r.body) || {};
    if (resp.code === "SUCCESS") return resp.data || {};
    await new Promise((res) => setTimeout(res, 5000));
  }
  throw new Error("签到状态查询失败：" + (resp.code || "?") + " " + (resp.msg || ""));
}

// ---------- AI-bean tasks + coupon exchange (ported from upstream cmcc_extra/cmcc_gold) ----------
// Everything reuses the activity session from the single mint; jump-type
// tasks exchange the same appToken for an hlwyxhdhub SSO ticket (no new
// mint) and reuse it across tasks.
const OPEN_TASK_ENTRY = BASE + "/hlwyxhdhub/act-wedrecharge/1024101716" +
  "?pageId=1849008675699650560&channelId=P00000093619";
const GOLD_TIERS = ["5\u5143\u8bdd\u8d39\u5238", "2\u5143\u8bdd\u8d39\u5238", "1.5\u5143\u8bdd\u8d39\u5238", "1\u5143\u8bdd\u8d39\u5238"];
const GOLD_MIN_STOCK = 100; // same rule as the web UI: stock <= 100 counts as sold out

async function apiCall(session, path, body, referer) {
  try {
    const headers = apiHeaders(session);
    if (referer) headers.referer = referer;
    const r = await http("post", BASE + path, headers, JSON.stringify(body || {}));
    const resp = parseJson(r.body);
    return resp || { code: "HTTP_" + r.status, msg: "响应不是 JSON" };
  } catch (e) {
    return { code: "NETWORK_ERROR", msg: e.message };
  }
}

function safeJumpUrl(ju) {
  // Outbound boundary for dynamic URLs: https public hostnames only, no raw IPs or intranet names
  const m = String(ju || "").match(/^https:\/\/([^\/:?#]+)/i);
  if (!m) return false;
  const host = m[1].toLowerCase();
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.indexOf(".") < 0) return false;
  if (host === "localhost" || /\.local$/.test(host) || /\.internal$/.test(host)) return false;
  return true;
}

async function openHandshake(ctx, jtToken, scan, jumpUrl) {
// Open-platform handshake: getOneTaskInfo for a cToken, then openFinish;
// report immediately first, on failure fetch a new cToken, wait scanTime, retry.
  try {
    let s2 = ctx.openSession;
    if (jumpUrl && safeJumpUrl(jumpUrl)) {
      // Wednesday tasks need the target page session for the handshake
      const sep = jumpUrl.indexOf("?") >= 0 ? "&" : "?";
      s2 = await exchangeSession(ctx.appToken, ctx.tpl, jumpUrl + sep + "jtToken=" + jtToken)
        .catch(() => ctx.openSession);
    }
    if (!s2) {
      let lastErr = null;
      for (const wait of [0, 3000]) {
        if (wait) await sleep(wait);
        try { ctx.openSession = await exchangeSession(ctx.appToken, ctx.tpl, OPEN_TASK_ENTRY); break; }
        catch (e) { lastErr = e; }
      }
      if (!ctx.openSession) throw lastErr || new Error("建立 hlwyxhdhub 会话失败");
      s2 = ctx.openSession;
    }
    const getCt = async () => {
      const info = await apiCall(s2, "/hlwyxhdhub/api/open/_pub/task/getOneTaskInfo", { jtToken });
      const d = info.data || {};
      return { ct: d.cToken || "", d };
    };
    let { ct, d } = await getCt();
    if (!ct) return false;
    let fin = await apiCall(s2, "/hlwyxhdhub/api/open/_pub/task/openFinish", { cToken: ct });
    if (fin.code === "SUCCESS") return true;
    ({ ct, d } = await getCt());
    if (!ct) return false;
    await sleep((parseInt(d.scanTime, 10) || scan || 0) * 1000 + 1000);
    fin = await apiCall(s2, "/hlwyxhdhub/api/open/_pub/task/openFinish", { cToken: ct });
    return fin.code === "SUCCESS";
  } catch (e) {
    log("开放平台握手失败：" + e.message);
    return false;
  }
}

async function runMarkTasks(session, ctx) {
  const tl = await apiCall(session, "/qwhdhub/api/mark/task/taskList", {});
  if (tl.code !== "SUCCESS") throw new Error("获取任务列表失败：" + (tl.code || "?") + " " + (tl.msg || ""));
  const tasks = (tl.data || {}).tasks || [];
  const ext = tasks.filter((t) => t.status === 0 && t.taskClasifiName === "\u5916\u90e8\u5408\u4f5c\u533a");
  const todo = tasks.filter((t) => t.status === 0 && t.taskClasifiName !== "\u5916\u90e8\u5408\u4f5c\u533a");
  let got = 0, skipped = 0, beans = 0;

  // Claim leftover completed-but-unclaimed rewards (status=1) first
  for (const t of tasks.filter((x) => x.status === 1)) {
    const aw = await apiCall(session, "/qwhdhub/api/mark/task/getTaskAward", { taskId: String(t.taskId || "") });
    if (aw.code === "SUCCESS") { got++; beans += Number((aw.data || {}).awardNum) || 0; }
    await sleep(300);
  }
  if (!todo.length) {
    return "AI豆任务：无待做任务" + (got ? "，已领取 " + got + "，剩余 +" + beans + " 豆" : "") +
      (ext.length ? " (" + ext.length + " external-partner tasks skipped)" : "");
  }

  for (const t of todo) {
    const tid = String(t.taskId || "");
    if (!tid) continue;
    const ju = String(t.jumpUrl || "");
    const info = await apiCall(session, "/qwhdhub/api/mark/task/taskInfo", { taskId: tid });
    const d = info.data || {};
    const taskType = String(d.taskType || ""); // taskInfo enum; differs from taskList, do not mix
    const scan = parseInt(d.scanTime, 10) || 0;
    const taskToken = d.taskToken || "";

    let done = false, r = null;
    if (taskToken) done = await openHandshake(ctx, taskToken, scan);
    if (!done) {
      r = await apiCall(session, "/qwhdhub/api/mark/task/finishTask", { taskId: tid, taskType });
      let msg = r.msg || "";
      if (r.code !== "SUCCESS" && msg.indexOf("\u516c\u4f17\u53f7") >= 0) { skipped++; await sleep(300); continue; }
      if (r.code !== "SUCCESS" && safeJumpUrl(ju)) {
        try {
          await http("get", ju, { "user-agent": WEB_UA, cookie: session.cookie });
          r = await apiCall(session, "/qwhdhub/api/mark/task/finishTask", { taskId: tid, taskType }, ju);
          if (r.code !== "SUCCESS" && scan) {
            await sleep(Math.min(scan, 15) * 1000 + 1000);
            r = await apiCall(session, "/qwhdhub/api/mark/task/finishTask", { taskId: tid, taskType }, ju);
          }
        } catch (e) { /* visiting the target page failed; do not block later checks */ }
        msg = r.msg || "";
      }
      if (r.code !== "SUCCESS" && (msg.indexOf("\u7279\u6b8a\u5904\u7406") >= 0 || msg.indexOf("openFinish") >= 0)) {
        const m = ju.match(/taskToken=([^&]+)/);
        if (m) done = await openHandshake(ctx, m[1], scan);
      }
    }

    if (done || (r && r.code === "SUCCESS")) {
      const aw = await apiCall(session, "/qwhdhub/api/mark/task/getTaskAward", { taskId: tid });
      const n = aw.code === "SUCCESS" ? Number((aw.data || {}).awardNum) || 0 : 0;
      log("AI豆任务完成：" + (t.taskName || tid) + " +" + n);
      got++; beans += n;
    } else {
      skipped++;
      log("AI豆任务跳过：" + (t.taskName || tid) + " " + ((r && (r.code + " " + (r.msg || ""))) || ""));
    }
    await sleep(400);
  }
  return "AI豆任务：" + todo.length + " 个待做，" + got + " 个完成" +
    (beans ? " +" + beans + " 豆" : "") +
    (skipped ? ", " + skipped + " 个跳过" : "") +
    (ext.length ? ", " + ext.length + " 个外部合作任务已排除" : "");
}

// early=true runs before the AI-bean tasks, right after check-in, so a
// balance that already covers the best in-stock tier grabs the coupon at
// 00:01 instead of after the tasks' scan waits. If the best in-stock tier
// is not yet affordable, the early pass does nothing: spending on a lower
// tier first could drop the balance below the top tier the tasks would
// have reached. The normal pass after the tasks then exchanges as before.
async function runGold(session, early) {
  const fetchState = async () => {
    const resp = await apiCall(session, "/qwhdhub/api/mark/task/getExchangeList", { channel: "app" });
    if (resp.code !== "SUCCESS") throw new Error("获取兑换列表失败：" + (resp.code || "?") + " " + (resp.msg || ""));
    const data = resp.data || {};
    return { balance: Number(data.currentFee) || 0, prizes: Array.isArray(data.prizes) ? data.prizes : [] };
  };
  const pick = (prizes, balance) => {
    for (const name of GOLD_TIERS) {
      const p = prizes.find((x) => x.name === name);
      if (!p || p.status !== "WITHOUT") continue; // USED = already exchanged / IN_QUEUE = delivering / delisted
      if ((Number(p.stock) || 0) <= GOLD_MIN_STOCK) continue;
      if ((Number(p.cost) || 0) > balance) continue;
      return p;
    }
    return null;
  };

  let state = await fetchState();
  const initialBalance = state.balance;
  if (early) {
    let ceiling = null;
    for (const name of GOLD_TIERS) {
      const p = state.prizes.find((x) => x.name === name);
      if (p && p.status === "WITHOUT" && (Number(p.stock) || 0) > GOLD_MIN_STOCK) { ceiling = p; break; }
    }
    if (!ceiling || (Number(ceiling.cost) || 0) > initialBalance) return [];
  }
  const lines = [(early ? "提前兑换，AI豆余额 " : "AI豆余额 ") + initialBalance];
  const exchanged = [], failed = [];
  const soldOut = {}; // tiers judged sold out by checkStock are not retried this round
  for (let round = 0; round < 8; round++) {
    state = await fetchState();
    const target = pick(state.prizes.filter((p) => !soldOut[p.name]), state.balance);
    if (!target) break;
    const stock = await apiCall(session, "/qwhdhub/api/mark/task/checkStock", { prizeId: target.id });
    const left = (stock.data || {}).stock;
    if (typeof left !== "number" || left <= GOLD_MIN_STOCK) {
      log(target.name + " 库存不足（" + left + "），尝试下一档");
      soldOut[target.name] = true;
      continue;
    }
    const resp = await apiCall(session, "/qwhdhub/api/mark/task/exchange", { prizeId: target.id });
    if (resp.code === "SUCCESS") {
      exchanged.push(target.name);
      lines.push("已兑换 " + target.name + "，在 App「我的奖品」里领取");
      await sleep(1000);
      continue;
    }
    const err = resp.data;
    const reason = err === 1 ? "内部员工账号不可兑换"
      : (err === 2 || err === 3) ? "今日已兑完" : "未知错误码 " + err;
    lines.push("兑换 " + target.name + " 失败：" + reason);
    failed.push(target.name);
    soldOut[target.name] = true;
    if (err === 1) break;
  }
  if (!exchanged.length && !failed.length) lines.push("本次无可兑换档位（豆不够 / 已兑换 / 已兑完）");
  else {
    const after = await fetchState().catch(() => null);
    if (after) lines[0] = (early ? "提前兑换，AI豆余额 " : "AI豆余额 ") + initialBalance + " -> " + after.balance;
  }
  return lines;
}


// ---------- AI seedling activity (ported from upstream cmcc_seed) ----------
// Auth: use the minted session cookie as a ticket for userLoginV2 to get
// a token, sent in the "phone" header. No extra autoLogin. Sunshine
// points must be redeemed manually on the activity page.
const SEED_BASE = "https://dev.coc.10086.cn/coc3/coc3-market-activity";
const SEED_LOGIN = "https://dev.coc.10086.cn/coc3/gr/login/ssoRights/userLoginV2";
const SEED_PAGE = "https://dev.coc.10086.cn/coc3/canvas/rightsmarket-h5-canvas/online/2026dmycj?pageRecorded=true";
const SEED_ACTIVITY = 17692, SEED_TASK_LIST = 55, SEED_SIGN_TASK = 3115;
const SEED_CHANNEL = "P00000011939", SEED_WTAC = "P00000008211_";
function seedStateKey(tpl) { return "cmcc_seed_state_multi_" + telHash(tpl.tel); }

async function seedPost(token, path, body) {
  try {
    const r = await http("post", SEED_BASE + path, {
      "user-agent": WEB_UA, accept: "application/json, text/plain, */*",
      "content-type": "application/json;charset=utf-8",
      origin: "https://dev.coc.10086.cn", referer: SEED_PAGE,
      "accept-language": "zh-CN,zh-Hans;q=0.9", phone: token,
    }, JSON.stringify(body || {}));
    return parseJson(r.body) || { resultCode: "HTTP_" + r.status, msg: "响应不是 JSON" };
  } catch (e) { return { resultCode: "NETWORK_ERROR", msg: e.message }; }
}

async function runSeed(ctx) {
  // Minted cookie as ticket for a token (verified upstream; no capture
  // needed). Shared with the coc3 modules via ctx cache: one exchange.
  let token;
  try { token = await getCoc3Token(ctx, SEED_PAGE); }
  catch (e) { throw new Error("AI豆苗令牌兑换失败（现签会话不被接受）"); }

  const growth = async () => {
    const r = await seedPost(token, "/api/activity/slgCredits/queryGrowthValue", { activityId: SEED_ACTIVITY });
    if (r.resultCode === -516 || String(r.msg || "").indexOf("\u767b\u5f55") >= 0)
      throw new Error("AI豆苗登录失效：" + (r.msg || r.resultCode));
    return r.resultCode === 0 ? (r.data || {}).growthValue : null;
  };
  const before = await growth();
  const lines = [];

  // Daily sign-in: local state + accumulateCount double check (same conservative approach as upstream)
  const state = parseJson($persistentStore.read(seedStateKey(ctx.tpl)) || "") || {};
  const today = todayStr();
  const info = await seedPost(token, "/cmpp-manage/task/getTaskSignInfo",
    { taskId: SEED_SIGN_TASK, needQyCredits: 1, needLimit: 0 });
  if (info.resultCode !== 0) {
    lines.push("AI豆苗签到：获取信息失败 " + info.resultCode + " " + (info.msg || ""));
  } else {
    const count = Number((info.data || {}).accumulateCount) || 0;
    const save = (c) => $persistentStore.write(
      JSON.stringify({ lastSignDate: today, lastSignCount: c }), seedStateKey(ctx.tpl));
    if (state.lastSignDate === today) lines.push("AI豆苗签到：今日已签（本地记录）");
    else if (state.lastSignCount != null && count > state.lastSignCount) { save(count); lines.push("AI豆苗签到：今日已签（天数已增加）"); }
    else if (state.lastSignCount == null && count > 0) { save(count); lines.push("AI豆苗签到：已有签到记录，今日不再签"); }
    else {
      const resp = await seedPost(token, "/cmpp-manage/task/accumulateSign", {
        taskId: SEED_SIGN_TASK, channelCode: SEED_CHANNEL, needLimit: 0,
        wtAc: SEED_WTAC,
        wtAcId: "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
          const r = (Math.random() * 16) | 0;
          return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
        }),
      });
      const awards = resp.data;
      if (resp.resultCode === 0 && Array.isArray(awards) && awards.length) {
        save(count + 1);
        lines.push("AI豆苗签到：成功 " + awards.map((a) => a.awardName || "奖励").join(", "));
      } else if ([500, 502].indexOf(resp.resultCode) >= 0 ||
                 /\u5df2\u7b7e|\u91cd\u590d/.test(String(resp.msg || ""))) {
        save(count);
        lines.push("AI豆苗签到：今日已签（" + (resp.msg || resp.resultCode) + ")");
      } else lines.push("AI豆苗签到：失败 " + resp.resultCode + " " + (resp.msg || ""));
    }
  }

  // Tasks: 1 browse/live, 2 share, 4/5 claim-follow attempts; 3 subscribe and 6 invite are skipped
  const tl = await seedPost(token, "/cmpp-manage/task/getGrowthTaskList", { taskListId: SEED_TASK_LIST });
  if (tl.resultCode !== 0) {
    lines.push("AI豆苗任务：获取列表失败 " + tl.resultCode + " " + (tl.msg || ""));
  } else {
    const todo = (tl.data || []).filter((t) => t.isFinish === 0);
    let done = 0, skipped = 0;
    const accepted = [];
    for (const t of todo) {
      const title = t.taskMainTitle || ("任务 " + t.taskId);
      const m = String(t.unfinishRedirectUrl || "").match(/\/online\/([^/?#]+)/);
      const target = m ? m[1] : "";
      if ([3, 6].indexOf(t.taskType) >= 0 || [1, 2, 4, 5].indexOf(t.taskType) < 0 ||
          (t.taskType !== 2 && !target)) { skipped++; continue; }
      const doTask = () => t.taskType === 2
        ? seedPost(token, "/cmpp-manage/task/share",
            { channelCode: SEED_CHANNEL, visitUrl: "2026dmycj", taskId: t.taskId })
        : seedPost(token, "/cmpp-manage/task/visit",
            { channelCode: SEED_CHANNEL, visitUrl: target, taskId: t.taskId });
      let resp = await doTask();
      if (typeof resp.data === "string" && resp.data.indexOf("\u9891\u7e41") >= 0) {
        await sleep(5000); resp = await doTask();
      }
      if (resp.resultCode === 0 && (resp.data == null || resp.data === true)) {
        done++; accepted.push(t.taskId); log("AI豆苗任务已上报：" + title);
      } else { skipped++; log("AI豆苗任务跳过：" + title + " " + (resp.msg || resp.data || resp.resultCode)); }
      await sleep(1000);
    }
    if (accepted.length) {
      await sleep(2000);
      const chk = await seedPost(token, "/cmpp-manage/task/getGrowthTaskList", { taskListId: SEED_TASK_LIST });
      if (chk.resultCode === 0) {
        const still = (chk.data || []).filter((t) => accepted.indexOf(t.taskId) >= 0 && t.isFinish !== 1);
        if (still.length) lines.push("AI豆苗任务：" + still.length + " 个等待状态刷新（奖励可能在路上）");
      }
    }
    lines.push("AI豆苗任务：" + done + " 个完成" + (skipped ? ", " + skipped + " 个跳过（订阅/邀请/关注类不自动做）" : ""));
  }

  // Collect sunshine bubbles
  const home = await seedPost(token, "/api/activity/slgCredits/getSlgCreditsHomePage", { activityId: SEED_ACTIVITY });
  if (home.resultCode !== 0) {
    lines.push("阳光：获取待收气泡失败 " + home.resultCode + " " + (home.msg || ""));
  } else {
    const records = (home.data || {}).unreceivedCreditsVOList || [];
    let got = 0;
    for (const rec of records) {
      const resp = await seedPost(token, "/api/activity/slgCredits/getGrowthBubble", {
        activityId: SEED_ACTIVITY, creditsRecordId: rec.recordId,
        referer: "2026dmycj", channelNo: SEED_CHANNEL,
      });
      if (resp.resultCode === 0) got += Number(rec.showNum) || 0;
      await sleep(500);
    }
    const after = await growth().catch(() => null);
    lines.push("阳光：" + (before == null ? "?" : before) + " -> " + (after == null ? "?" : after) +
      (got ? "（已收取 +" + got + ")" : "（无待收）"));
  }
  return lines;
}


// ---------- coc3 rights-market activities (lucky sign / monthly scratch / weekly flip) ----------
// Auth is shared with the seedling module: the minted session cookie is
// exchanged once via userLoginV2 for a token sent in the "phone" header
// (cached on ctx, so these modules add no extra mint and no extra login).
// Lucky sign endpoints/taskId are from the public cmcc_coc.py reference
// (getTaskSignInfo / accumulateSign / currentLottery, taskId 3157); the
// page channel was updated to the current page channelCode. Monthly
// scratch / weekly flip endpoint paths were confirmed from real-device
// request records on 2026-12-23 (currentLottery, residueLotteryCount,
// task/visit under cmpp-manage), but request bodies were not visible, so
// activityId/channel field names are candidates. Flow: currentLottery
// (scene/channelCode/pageCode/activityCode) to learn the activityId,
// then residueLotteryCount to confirm remaining chances; the draw
// endpoint (lottery/draw, same candidate as lucky) is only called when
// residueLotteryCount explicitly reports chances > 0. Any unclear step
// skips and names the step and response code in the notification.
const COC3_BASE = "https://dev.coc.10086.cn/coc3/coc3-market-activity";
const COC3_LOGIN = "https://dev.coc.10086.cn/coc3/gr/login/ssoRights/userLoginV2";
const LUCKY_PAGE = "https://dev.coc.10086.cn/coc3/canvas/rightsmarket-h5-canvas/online/26xysrqtybld?channelCode=P00000112150";
const LUCKY_TASK_ID = 3157;
const LUCKY_CHANNEL = "P00000112150";
const LUCKY_LOTTERY_IDS = [17788, 17789, 17790];
const WEEKLY_PAGE = "https://dev.coc.10086.cn/coc3/canvas/rightsmarket-h5-canvas/online/zzcj2?channelCode=P00000152631";
const WEEKLY_CHANNEL = "P00000152631";
const WEEKLY_SLUG = "zzcj2";

function uuid4() {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
  });
}

async function getCoc3Token(ctx, referer) {
  if (ctx.coc3Token) return ctx.coc3Token;
  const login = await http("post", COC3_LOGIN, {
    "user-agent": WEB_UA, accept: "application/json, text/plain, */*",
    "content-type": "application/json;charset=utf-8",
    origin: "https://dev.coc.10086.cn", referer: referer || SEED_PAGE,
    "accept-language": "zh-CN,zh-Hans;q=0.9",
  }, JSON.stringify({ ticket: ctx.appToken, ticketType: 11, businessType: "RIGHTS_MARKET",
    wxoaType: "", m1: "", m2: "", s1: "", s2: "", from: "", jsid: ctx.appToken }));
  const token = ((parseJson(login.body) || {}).data || {}).token;
  if (!token) throw new Error("coc3 令牌兑换失败（现签会话不被接受）");
  ctx.coc3Token = token;
  return token;
}

async function coc3Post(ctx, path, body, referer) {
  const token = await getCoc3Token(ctx, referer);
  try {
    const r = await http("post", COC3_BASE + path, {
      "user-agent": WEB_UA, accept: "application/json, text/plain, */*",
      "content-type": "application/json;charset=utf-8",
      origin: "https://dev.coc.10086.cn", referer: referer || SEED_PAGE,
      "accept-language": "zh-CN,zh-Hans;q=0.9", phone: token,
    }, JSON.stringify(body || {}));
    return parseJson(r.body) || { resultCode: "HTTP_" + r.status, msg: "响应不是 JSON" };
  } catch (e) { return { resultCode: "NETWORK_ERROR", msg: e.message }; }
}

function chanceOf(data) {
  if (!data || typeof data !== "object") return null;
  for (const k of ["remainTimes", "remain", "chance", "抽奖机会", "lotteryTimes",
                   "drawTimes", "userChance", "remainChance", "times",
                   "residueLotteryCount", "residueCount", "residue",
                   "leftTimes", "surplusTimes", "availableTimes"]) {
    if (data[k] != null && !isNaN(Number(data[k]))) return Number(data[k]);
  }
  const act = data.activity;
  if (act && typeof act === "object") return chanceOf(act);
  return null;
}
function prizeNameOf(resp) {
  const d = resp && resp.data;
  if (Array.isArray(d) && d.length) return d[0].awardName || d[0].prizeName || d[0].skuName || "";
  if (d && typeof d === "object") return d.awardName || d.prizeName || d.skuName || d.name || "";
  return "";
}

// Lucky 3-day sign (now "daily rewards"): sign once per day, then draw
// only when currentLottery reports a remaining chance for a known id.
async function runLucky(ctx) {
  const lines = [];
  const info = await coc3Post(ctx, "/cmpp-manage/task/getTaskSignInfo",
    { taskId: LUCKY_TASK_ID, needLimit: 0 }, LUCKY_PAGE);
  if (String(info.resultCode) !== "0")
    throw new Error("日日领好礼信息获取失败：" + info.resultCode + " " + (info.msg || ""));
  const d = info.data || {};
  let count = Number(d.accumulateCount) || 0;
  if (d.signToday) lines.push("日日领好礼：今日已签，累计 " + count + " 天");
  else if (d.limitCount) lines.push("日日领好礼：已达签到上限，跳过");
  else {
    const resp = await coc3Post(ctx, "/cmpp-manage/task/accumulateSign", {
      taskId: LUCKY_TASK_ID, channelCode: LUCKY_CHANNEL, needLimit: 0,
      wtAc: LUCKY_CHANNEL + "_", wtAcId: uuid4(),
    }, LUCKY_PAGE);
    if (String(resp.resultCode) === "0") {
      count++;
      const awards = Array.isArray(resp.data)
        ? resp.data.map((a) => a.awardName || a.skuName).filter(Boolean) : [];
      lines.push("日日领好礼：签到成功，累计 " + count + " 天" +
        (awards.length ? " (" + awards.join(", ") + ")" : ""));
    } else if (/\u5df2\u7b7e|\u91cd\u590d/.test(String(resp.msg || ""))) {
      lines.push("日日领好礼：今日已签（" + resp.msg + ")");
    } else lines.push("日日领好礼：签到失败 " + resp.resultCode + " " + (resp.msg || ""));
  }
  for (const aid of LUCKY_LOTTERY_IDS) {
    const lr = await coc3Post(ctx, "/cmpp-manage/lottery/currentLottery",
      { activityId: aid, scene: 1 }, LUCKY_PAGE);
    const ld = (lr && lr.data) || {};
    const chance = chanceOf(ld);
    if (chance == null) {
      log("日日领好礼抽奖 " + aid + "：未报告剩余次数（" +
        (ld.resultMsg || lr.msg || lr.resultCode) + "），不抽");
      continue;
    }
    if (chance <= 0) continue;
    const draw = await coc3Post(ctx, "/cmpp-manage/lottery/draw",
      { activityId: aid, scene: 1, channelCode: LUCKY_CHANNEL }, LUCKY_PAGE);
    lines.push("日日领好礼抽奖 " + aid + ": " + (String(draw.resultCode) === "0"
      ? "抽中" + (prizeNameOf(draw) ? " " + prizeNameOf(draw) : "")
      : "抽奖失败 " + draw.resultCode + " " + (draw.msg || "") + "（接口未确认）"));
    await sleep(1000);
  }
  return lines;
}

// Shared monthly/weekly probe: currentLottery learns the activityId,
// residueLotteryCount confirms remaining chances. Returns either
// { activityId, chance, tasks } or { stage, code, msg } naming the
// step that could not be confirmed (never draws on a guess).
async function lotteryProbe(ctx, slug, channel, page) {
  const cur = await coc3Post(ctx, "/cmpp-manage/lottery/currentLottery",
    { scene: 1, channelCode: channel, pageCode: slug, activityCode: slug }, page);
  const d0 = (cur && cur.data) || {};
  const d = Array.isArray(d0) ? (d0[0] || {}) : d0;
  const act = (d.activity && typeof d.activity === "object") ? d.activity : {};
  const activityId = d.activityId || d.lotteryActivityId || act.activityId ||
    act.id || d.id || null;
  if (!activityId)
    return { stage: "currentLottery", code: cur.resultCode,
             msg: d.resultMsg || cur.msg || "响应没有 activityId" };
  const res = await coc3Post(ctx, "/cmpp-manage/lottery/residueLotteryCount",
    { activityId, id: activityId, scene: 1, channelCode: channel }, page);
  const rd = (res && res.data != null) ? res.data : {};
  const chance = typeof rd === "number" ? rd : chanceOf(rd);
  if (chance == null)
    return { stage: "residueLotteryCount", code: res.resultCode,
             msg: (rd && rd.resultMsg) || res.msg || "未报告剩余次数" };
  return { activityId, chance, tasks: Array.isArray(d.tasks) ? d.tasks : [] };
}

// Weekly flip cards: chances come from visits/browse tasks. Browse tasks
// are only reported when the probe response lists them with a visit slug
// (task/visit path confirmed from real-device records); anything needing
// a real in-app jump is skipped and said so. Each flip re-probes the
// remaining count before drawing again (cap 5).
async function runWeeklyFlip(ctx) {
  let p = await lotteryProbe(ctx, WEEKLY_SLUG, WEEKLY_CHANNEL, WEEKLY_PAGE);
  if (p.stage)
    return ["周周有好礼：跳过于 " + p.stage + "（代码 " + p.code +
      " " + p.msg + "）；浏览任务未自动化"];
  const lines = [];
  let reported = 0;
  for (const t of p.tasks) {
    const m = String(t.unfinishRedirectUrl || t.visitUrl || "").match(/\/online\/([^/?#]+)/);
    if (t.isFinish || !m || !t.taskId) continue;
    const r = await coc3Post(ctx, "/cmpp-manage/task/visit",
      { channelCode: WEEKLY_CHANNEL, visitUrl: m[1], taskId: t.taskId }, WEEKLY_PAGE);
    if (String(r.resultCode) === "0") reported++;
    await sleep(800);
  }
  if (p.tasks.length)
    lines.push("周周有好礼浏览任务：" + reported + " 个已上报" +
      (reported < p.tasks.length ? "，其余需 App 内跳转，已跳过" : ""));
  if (reported) {
    const p2 = await lotteryProbe(ctx, WEEKLY_SLUG, WEEKLY_CHANNEL, WEEKLY_PAGE);
    if (!p2.stage) p = p2;
  }
  let flips = 0;
  const prizes = [];
  while (p.chance > 0 && flips < 5) {
    const draw = await coc3Post(ctx, "/cmpp-manage/lottery/draw",
      { activityId: p.activityId, scene: 1, channelCode: WEEKLY_CHANNEL }, WEEKLY_PAGE);
    if (String(draw.resultCode) !== "0") {
      lines.push("周周有好礼：翻牌失败 " + draw.resultCode + " " + (draw.msg || "") + "（接口未确认）");
      break;
    }
    flips++;
    if (prizeNameOf(draw)) prizes.push(prizeNameOf(draw));
    await sleep(1000);
    const p2 = await lotteryProbe(ctx, WEEKLY_SLUG, WEEKLY_CHANNEL, WEEKLY_PAGE);
    if (p2.stage) { p = { activityId: p.activityId, chance: null, tasks: [] }; break; }
    p = p2;
  }
  lines.push("周周有好礼：翻了 " + flips + " 次" +
    (prizes.length ? " (" + prizes.join(", ") + ")" : "") +
    "，剩余次数 " + (p.chance == null ? "?" : p.chance));
  return lines;
}

// ---------- shared qwhdhub caller (each activity exchanges its own session from the same minted appToken) ----------
async function qwhdCall(session, method, path, body) {
  try {
    const r = await http(method, BASE + path, apiHeaders(session),
      method === "post" ? JSON.stringify(body || {}) : null);
    return parseJson(r.body) || { code: "HTTP_" + r.status, msg: "响应不是 JSON" };
  } catch (e) { return { code: "NETWORK_ERROR", msg: e.message }; }
}

// ---------- weekly rating rewards (ported from upstream cmcc_rate) ----------
// One full-score rating per week gives +10 rating coins; 20 coins exchange
// for a 2 CNY credit coupon (max 4 per month). Safe to run daily: it checks
// the remaining chance first and skips if already rated this week.
const RATE_ENTRY = BASE + "/qwhdhub/assess/1024071116?A_C_CODE=mbQ0p2z44K&channelId=P00000054182&yx=1182211444";
async function runRate(ctx) {
  const session = await exchangeSession(ctx.appToken, ctx.tpl, RATE_ENTRY);
  const lines = [];
  const st = (await qwhdCall(session, "get", "/qwhdhub/assess/markStatus")).data || {};
  if (st.chance) {
    const r = await qwhdCall(session, "get", "/qwhdhub/assess/assess?score=10&time=" + Date.now());
    lines.push(r.code === "SUCCESS" ? "评价奖励：满分评价已提交，+10 币"
      : "评价奖励：评价失败 " + r.code + " " + (r.msg || ""));
    await sleep(500);
  } else lines.push("评价奖励：本周已评价（上次 " + (st.score != null ? st.score : "?") + ")");
  const acc = (await qwhdCall(session, "post", "/qwhdhub/account/query", {})).data || {};
  const balance = Number(acc.balance) || 0;
  const info = (await qwhdCall(session, "get", "/qwhdhub/activity/info")).data || {};
  const pz = (await qwhdCall(session, "get", "/qwhdhub/assess/prizeStatus")).data || {};
  const statusMap = pz.prizeStatusHashMap || {};
  const prizes = (info.prizes || []).filter((p) => statusMap[String(p.id)]);
  const target = prizes.find((p) => String(p.name || "").trim() === "2\u5143\u8bdd\u8d39\u5238") ||
    prizes.find((p) => String(p.name || "").indexOf("\u8bdd\u8d39") >= 0);
  lines.push("评价币余额 " + balance + "，本月剩余兑换次数：" + (pz.remain != null ? pz.remain : "?"));
  if (target && balance >= (Number(target.exchangePrice) || 0) && Number(pz.remain) > 0) {
    const r = await qwhdCall(session, "get",
      "/qwhdhub/assess/redeem?prizeId=" + target.id + "&time=" + Date.now());
    lines.push(r.code === "SUCCESS"
      ? "评价奖励：已兑换 " + target.name + "；48 小时内到账，查看「我的奖品」"
      : "评价奖励：兑换失败 " + r.code + " " + (r.msg || ""));
  }
  return lines;
}

// ---------- Wednesday recharge day (ported from upstream cmcc_wed; 08:00 flash sale not included) ----------
// Daily tasks grant draw chances; completing puzzles unlocks recharge
// discount coupons (5% -> 10% -> 20% off, cleared at month end).
// Invite/recharge/browse-check-in-page tasks are not automated.
const WED_SKIP = { yqyh: 1, czhf: 1, llym: 1, dlhd: 1 };
const WED_TIERS = { 1: "95折券", 2: "9折券", 3: "8折券" };
const WED_RECEIVE = { 1: "r6", 2: "r5", 3: "r4" };
async function wedCall(session, path, body) {
  const r = await qwhdCall(session, "post", "/hlwyxhdhub/api/wedrecharge/" + path, body || {});
  if (String(r.code) !== "0") throw new Error(path + " 失败：" + r.code + " " + (r.msg || ""));
  return r.data || {};
}
function puzzleComplete(pieces) {
  const vals = Object.values(pieces || {});
  return vals.length > 0 && vals.every((v) => /^\d+$/.test(String(v)) && Number(v) >= 1);
}
function puzzleText(state) {
  const pics = state.pictureList || {};
  return Object.keys(pics).sort((a, b) => a - b).map((idx) => {
    const pieces = pics[idx] || {};
    const have = Object.values(pieces).filter((v) => /^\d+$/.test(String(v)) && Number(v) >= 1).length;
    return "拼图 " + idx + " (" + (WED_TIERS[idx] || "") + ") " + have + "/" + Object.keys(pieces).length +
      (puzzleComplete(pieces) ? " 已完成" : "");
  }).join(", ");
}
async function runWed(ctx) {
  // Always exchange a fresh session through the Wednesday entry page.
  // A session exchanged for another activity is rejected by the
  // wedrecharge API ("path not included in plugin").
  const s = await exchangeSession(ctx.appToken, ctx.tpl, OPEN_TASK_ENTRY);
  await wedCall(s, "queryActivityInfo");
  let state = await wedCall(s, "queryPictureActInfo");
  const tasks = await wedCall(s, "taskList");
  const lines = ["周三充值日：剩余抽奖 " + state.drawTimes + " 次，" + puzzleText(state)];
  let doneTasks = 0, skipped = 0;
  for (const t of (Array.isArray(tasks) ? tasks : [])) {
    if (WED_SKIP[t.taskId] || t.status === 2) continue;
    if (t.requireTimes > 0 && (t.completedTimes || 0) >= t.requireTimes) continue;
    let ok = false;
    try { await wedCall(s, "finishTask", { taskId: t.taskId }); ok = true; }
    catch (e) { log("周三任务直接上报被拒 " + t.taskId + ": " + e.message); }
    if (!ok) {
      try {
        const jt = await wedCall(s, "getJtToken", { taskId: t.taskId });
        if (typeof jt === "string" && jt)
          ok = await openHandshake(ctx, jt, 5, t.jumpUrl || "");
        if (ok) {
          const cur = (await wedCall(s, "taskList")).find((x) => x.taskId === t.taskId);
          ok = !!cur && cur.status === 2;
        }
      } catch (e) { log("周三任务握手失败 " + t.taskId + ": " + e.message); }
    }
    if (ok) doneTasks++; else skipped++;
    await sleep(800);
  }
  if (doneTasks || skipped)
    lines.push("周三任务：" + doneTasks + " 个完成" + (skipped ? ", " + skipped + " 个未完成" : "") +
      "（邀请/充值/浏览类不自动做）");
  let draws = 0;
  for (let i = 0; i < 30; i++) {
    state = await wedCall(s, "queryPictureActInfo");
    if (!(Number(state.drawTimes) > 0)) break;
    const active = Number(state.activeIndex) || 1;
    if (puzzleComplete((state.pictureList || {})[String(active)])) {
      lines.push("周三抽奖：拼图 " + active + " 已完成，保留 " + state.drawTimes + " 次抽奖不用");
      break;
    }
    const r = await qwhdCall(s, "post", "/hlwyxhdhub/api/wedrecharge/drawPicture", { round: "dp" + active });
    if (String(r.code) !== "0") { lines.push("周三抽奖：已停止 " + r.code + " " + (r.msg || "")); break; }
    draws++;
    await sleep(1200);
  }
  state = await wedCall(s, "queryPictureActInfo");
  if (draws) lines.push("周三抽奖：抽了 " + draws + " 次，" + puzzleText(state) + ", " + state.drawTimes + " 次剩余");
  for (const idx of Object.keys(state.pictureList || {}).sort((a, b) => a - b)) {
    if (!puzzleComplete(state.pictureList[idx]) || !WED_RECEIVE[idx]) continue;
    const r = await qwhdCall(s, "post", "/hlwyxhdhub/api/wedrecharge/receiveNew", { round: WED_RECEIVE[idx] });
    if (String(r.code) === "0") {
      const prizes = ((r.data || {}).actPrizes || []).map((p) => p.prizeName).filter(Boolean);
      lines.push("周三领取：" + WED_TIERS[idx] + " 已领取" + (prizes.length ? " (" + prizes.join(", ") + ")" : "") + "；月底前使用");
    } else if (String(r.msg || "").indexOf("\u5df2\u9886\u53d6") >= 0) lines.push("周三领取：" + WED_TIERS[idx] + " 已领取过");
    else lines.push("周三领取：" + WED_TIERS[idx] + " " + (r.msg || r.code));
    await sleep(1000);
  }
  return lines;
}

// ---------- bonus activities (ported from upstream cmcc_extra --games) ----------
// Saturday game center check-in + token tasks (game coins can be drawn
// from Saturday 12:00; the 00:01 full run only accumulates, the Saturday
// 12:05 draw run spends them), drama rewards check-in + video tasks
// (chances open on Sunday, inside the 00:01 window), weekly play-to-win.
const GAME_ACTS = [
  { name: "周六游戏中心", entry: BASE + "/qwhdhub/diy-client/1126086939?A_C_CODE=pXMkQhEmZ7&channelId=P00000119581",
    signDo: ["post", "/qwhdhub/api/diySaturdayGame/clockIn"], signQuery: ["post", "/qwhdhub/api/diySaturdayGame/getClockInStatus"],
    signed: (d) => !!d.signed || String(d.message || "").indexOf("\u5df2\u7b7e\u5230") >= 0,
    component: "50HQAg0-9YaSW4St7MDT",
    lottery: { wallet: "remainGameVal", cost: 10, count: "remain", weekday: 6, startHour: 12, label: "游戏币", stopOnMiss: true } },
  { name: "短剧奖励", entry: BASE + "/qwhdhub/diy-client/1126082530?A_C_CODE=10hep1ZhkL&channelId=P00000119581",
    signDo: ["get", "/qwhdhub/api/diyVideoDayRedesign/sign/doSign"], signQuery: ["get", "/qwhdhub/api/diyVideoDayRedesign/sign/querySignStatus"],
    signed: (d) => d.todaySignFlag === "1",
    component: "4EC96l0-9btuobajC9Yu", videoDay: true,
    lottery: { wallet: "remain", cost: 1, count: null, weekday: 0, label: "抽奖机会", stopOnMiss: false } },
  { name: "玩游戏赢话费", entry: BASE + "/qwhdhub/diy-client/1126090514?A_C_CODE=aEvxYYAV3C&channelId=P00000119581",
    component: "7M6vIq0-TFMj5T-ZGjks" },
];
async function diyTasks(session, component) {
  const resp = await qwhdCall(session, "get", "/qwhdhub/diyTask/list/" + component);
  const tasks = resp.data || [];
  if (!tasks.length && resp.code !== "SUCCESS")
    return "令牌任务列表获取失败：" + resp.code + " " + (resp.msg || "");
  const todo = tasks.filter((t) => t.taskStage === "UNDO");
  let done = 0;
  for (const t of todo) {
    if (!t.taskId) continue;
    await qwhdCall(session, "post", "/qwhdhub/diyTask/finish/" + t.taskId, {});
    const chk = await qwhdCall(session, "get", "/qwhdhub/diyTask/list/" + component);
    const cur = (chk.data || []).find((x) => x.taskId === t.taskId);
    if (!cur || cur.taskStage === "DONE") done++;
    await sleep(1200);
  }
  return "令牌任务：" + todo.length + " 个待做，" + done + " 个完成";
}
async function diyLottery(session, cfg) {
  const rem = await qwhdCall(session, "post", "/qwhdhub/diyLottery/period/remain/" + cfg.component, {});
  if (rem.code !== "SUCCESS") return "抽奖[" + cfg.label + "] 余额查询失败：" + rem.code;
  const d = rem.data || {};
  const wallet = Number(d[cfg.wallet]) || 0;
  let n = Math.floor(wallet / cfg.cost);
  if (cfg.count) n = Math.min(n, Number(d[cfg.count]) || 0);
  const head = "抽奖[" + cfg.label + "] 余额 " + wallet + ", " + n + " 次可抽";
  if (n <= 0) return head;
  const now = new Date();
  if ((cfg.weekday != null && now.getDay() !== cfg.weekday) ||
      (cfg.startHour && now.getHours() < cfg.startHour))
    return head + "，窗口未开，未消耗" + (cfg.startHour ? "（周六 12:05 自动抽）" : "");
  const results = [];
  for (let i = 0; i < n; i++) {
    const r = await qwhdCall(session, "get", "/qwhdhub/diyLottery/lotterySafely/" + cfg.component);
    const won = r.code === "SUCCESS" ? (r.data || [])[0] : null;
    if (won) results.push(won.prizeName || "?");
    else if (r.code === "SUCCESS" || r.code === "NOT_WON") {
      results.push("未中奖");
      if (cfg.stopOnMiss) break;
    } else { results.push("失败（" + r.code + ")"); break; }
    await sleep(1500);
  }
  return head + "，抽了 " + results.length + " 次：" + results.join(" / ");
}
async function videoDay(session) {
  const listTasks = async () => {
    const r = await qwhdCall(session, "get", "/qwhdhub/api/diyVideoDayRedesign/task/queryDiyVideoTask");
    if (r.code !== "SUCCESS") return null;
    const todo = ((r.data || {}).undoTodayTaskList || []).filter((t) =>
      t.taskStage === "UNDO" && Number(t.todayRemain) > 0 && Number(t.earnOpportunity) > 0);
    const video = todo.filter((t) =>
      String(t.name || "").indexOf("\u89c6\u9891") >= 0 || String(t.description || "").indexOf("\u89c6\u9891") >= 0 ||
      String(t.url || "").indexOf("cmlive") >= 0);
    return video.length ? video : (todo.length === 1 ? todo : []);
  };
  let tasks = await listTasks();
  if (!tasks) return "获取视频任务列表失败";
  if (!tasks.length) return "视频任务今日已完成";
  const ydrz = (await qwhdCall(session, "get", "/qwhdhub/user/getYDRZToken?targetSourceId=017027")).data || "";
  if (!ydrz) return "视频任务失败：YDRZ 票据为空";
  const loginR = await http("post", "https://v.cmcc-cs.cn/cmlive/api/user/auth/cmpassLoginByCmToken",
    { "user-agent": WEB_UA, accept: "application/json, text/plain, */*",
      "content-type": "application/json;charset=utf-8", origin: "https://v.cmcc-cs.cn",
      referer: "https://v.cmcc-cs.cn/cmlive/live/feed?id=102518&cmliveChannelId=203&belongChannelId=203&secondChannel=spr&openSelfResearch=1&tagId=157&jtCode=1" },
    JSON.stringify({ cmpassToken: ydrz }));
  const loginResp = parseJson(loginR.body) || {};
  const jwt = typeof loginResp.object === "string" ? loginResp.object : "";
  if (loginResp.rtnCode !== "0" || !jwt) return "视频任务失败：视频站登录被拒 " + (loginResp.rtnMsg || loginResp.rtnCode);
  const cmliveGet = async (path, jt) => {
    const r = await http("get", "https://v.cmcc-cs.cn/cmlive/api" + path, {
      "user-agent": WEB_UA, accept: "application/json, text/plain, */*",
      origin: "https://v.cmcc-cs.cn", "x-requested-with": "XMLHttpRequest",
      authorization: jwt,
      referer: "https://v.cmcc-cs.cn/cmlive/live/feed?id=102518&cmliveChannelId=203&belongChannelId=203&secondChannel=spr&openSelfResearch=1&tagId=157&jtCode=1&jtToken=" + jt,
    });
    return parseJson(r.body) || {};
  };
  let okCount = 0;
  for (let round = 0; round < 5; round++) {
    tasks = await listTasks();
    if (!tasks || !tasks.length) break;
    const t = tasks[0];
    let jt = String(t.param || "");
    if (jt.indexOf("QWHD_") !== 0 && t.taskId) jt = "QWHD_" + t.taskId;
    if (!jt) break;
    if (t.url && String(t.url).indexOf("/") === 0) {
      try { await http("get", BASE + t.url, apiHeaders(session)); } catch (e) {}
    }
    const info = await cmliveGet("/advert/lottery/getFiveMinuteTaskInfo?token=" + encodeURIComponent(jt), jt);
    const d = ((info.object || {}).data) || {};
    if (info.rtnCode !== "0" || (info.object || {}).code !== "SUCCESS" || !d.status) break;
    if (String(d.status) === "0") { okCount++; await sleep(1000); continue; }
    if (String(d.status) !== "1" || !d.cToken) break;
    const fin = await cmliveGet("/advert/lottery/fiveMinuteTaskFinish?token=" + encodeURIComponent(d.cToken), jt);
    if (fin.rtnCode !== "0" || !(fin.object || {}).data) break;
    okCount++;
    await sleep(1000);
  }
  return okCount ? "视频任务完成 " + okCount + " 次（+抽奖机会）" : "视频任务未完成";
}
async function runGames(ctx, drawOnly) {
  const lines = [];
  for (const act of GAME_ACTS) {
    if (drawOnly && !act.lottery) continue;
    try {
      const session = await exchangeSession(ctx.appToken, ctx.tpl, act.entry);
      const parts = [];
      if (!drawOnly && act.signDo) {
        const st = await qwhdCall(session, act.signQuery[0], act.signQuery[1],
          act.signQuery[0] === "post" ? {} : null);
        if (act.signed(st.data || {})) parts.push("今日已签到");
        else {
          const r = await qwhdCall(session, act.signDo[0], act.signDo[1],
            act.signDo[0] === "post" ? {} : null);
          parts.push(r.code === "SUCCESS" || String(r.msg || "").indexOf("\u5df2\u7b7e") >= 0
            ? "签到成功" : "签到失败 " + (r.msg || r.code));
        }
      }
      if (!drawOnly && act.component) parts.push(await diyTasks(session, act.component));
      if (!drawOnly && act.videoDay) parts.push(await videoDay(session));
      if (act.lottery) parts.push(await diyLottery(session, Object.assign({ component: act.component }, act.lottery)));
      lines.push(act.name + ": " + parts.join("; "));
    } catch (e) {
      lines.push(act.name + ": " + e.message);
    }
    await sleep(1500);
  }
  return lines;
}

async function runCheckin(tpl) {
  const tail = String(tpl.tel).slice(-4);
  const appToken = await mintCookie(tpl);
  log("尾号" + tail + " 现签成功");
  const session = await exchangeSession(appToken, tpl);
  const today = todayStr();
  let status = await markStatus(session);
  let days = (status.userinfo || {}).accumulateTimes;
  const signed = (status.markstatus || []).some((d) => d.date === today && d.status === "1");
  const lines = [];
  if (signed) {
    lines.push("尾号" + tail + "：今日已签到，累计 " + days + " 天");
  } else {
    const r = await http("post", BASE + "/qwhdhub/api/mark/mark31/domark", apiHeaders(session), JSON.stringify({ date: today }));
    const result = parseJson(r.body) || {};
    if (result.code === "SUCCESS" || String(result.msg || "").indexOf("\u5df2\u7b7e") >= 0 || result.status === "HAVE_MARKED") {
      status = await markStatus(session).catch(() => status);
      days = (status.userinfo || {}).accumulateTimes;
      lines.push("尾号" + tail + "：签到成功，累计 " + days + " 天");
      const prize = (result.data || {}).markPrize;
      if (prize && prize.name) {
        const unit = prize.prizeCategory === "FLOW" ? "MB" : prize.prizeCategory === "FEE" ? " 元" : "";
        lines.push("  中奖：" + prize.name + (prize.prizeValue ? " " + prize.prizeValue + unit : ""));
      }
    } else {
      throw new Error("签到失败：" + (result.code || "?") + " " + (result.msg || ""));
    }
  }
  for (const task of status.taskAwardChance || []) {
    if (!task || !task.id) continue;
    try {
      const r = await http("post", BASE + "/qwhdhub/api/mark/mark31/taskAward/" + task.id, apiHeaders(session), "{}");
      const d = (parseJson(r.body) || {}).data || {};
      if (d.prizeName) {
        const unit = d.prizeCategory === "FLOW" ? "MB" : d.prizeCategory === "FEE" ? " 元" : "";
        lines.push("  [奖励] " + d.prizeName + (d.prizeValue ? " " + d.prizeValue + unit : ""));
      }
    } catch (e) { log("奖励领取失败 任务=" + task.id + ": " + e.message); }
    await sleep(1200);
  }
  // Extra steps: failures are only reported, never affect check-in
  const ctx = { appToken, tpl, openSession: null, coc3Token: null };
  try {
    for (const l of await runGold(session, true)) lines.push("  " + l);
  } catch (e) {
    log("提前兑换AI豆失败：" + e.message);
    lines.push("  提前兑换：" + e.message);
  }
  try {
    lines.push("  " + await runMarkTasks(session, ctx));
  } catch (e) {
    log("AI豆任务失败：" + e.message);
    lines.push("  AI豆任务：" + e.message);
  }
  try {
    for (const l of await runGold(session)) lines.push("  " + l);
  } catch (e) {
    log("AI豆兑换失败：" + e.message);
    lines.push("  AI豆兑换：" + e.message);
  }
  for (const [name, fn] of [["评价奖励", runRate], ["周三充值日", runWed], ["福利活动", runGames],
     ["日日领好礼", runLucky],
     ["周周有好礼", runWeeklyFlip]]) {
    try {
      for (const l of await fn(ctx)) lines.push("  " + l);
    } catch (e) {
      log(name + " 失败：" + e.message);
      lines.push("  " + name + ": " + e.message);
    }
  }
  try {
    for (const l of await runSeed(ctx)) lines.push("  " + l);
  } catch (e) {
    log("AI豆苗失败：" + e.message);
    lines.push("  AI豆苗：" + e.message);
  }
  return lines;
}

async function runDraw(tpl) {
  const tail = String(tpl.tel).slice(-4);
  const appToken = await mintCookie(tpl);
  log("尾号" + tail + " 现签成功（抽奖模式）");
  const ctx = { appToken, tpl, openSession: null };
  const lines = ["尾号" + tail + "：周六抽奖"];
  for (const l of await runGames(ctx, true)) lines.push("  " + l);
  return lines;
}

async function main() {
  if (typeof $request !== "undefined" && $request.url) {
    if ($request.url.indexOf("uamonekeylogin") >= 0 || $request.url.indexOf("uamrandcodelogin") >= 0) { captureTemplate(); return; }
    $done({}); return;
  }
  let templates = loadTemplates();
  const argRaw = (typeof $argument !== "undefined" && $argument != null) ? String($argument).trim().toLowerCase() : "";
  if (argRaw.indexOf("only") === 0) {
    const tail = argRaw.slice(4);
    templates = templates.filter((t) => String(t.tel).slice(-4) === tail);
  }
  templates.sort((a, b) => String(a.tel).localeCompare(String(b.tel)));
  if (argRaw.indexOf("slot") === 0) {
    const idx = parseInt(argRaw.slice(4), 10);
    templates = templates[idx] ? [templates[idx]] : [];
    if (!templates.length) { log("时段 " + idx + " 没有账号，跳过"); $done(); return; }
  }
  if (!templates.length) {
    notify("中国移动签到失败（多号）", "尚无模板：在中国移动 App 登录（一键登录或验证码），等模板更新通知");
    $done();
    return;
  }
  const mode = (typeof $argument !== "undefined" && $argument != null)
    ? String($argument).trim().toLowerCase() : "";
  if (mode === "draw") {
    const all = [];
    for (const tpl of templates) {
      try { for (const l of await runDraw(tpl)) all.push(l); }
      catch (e) { all.push("尾号" + String(tpl.tel).slice(-4) + "：抽奖失败：" + e.message); }
      await sleep(3000);
    }
    notify("中国移动周六抽奖（多号）", all.join("\n"));
    log(all.join(" | "));
    $done();
    return;
  }
  const doneMap = parseJson($persistentStore.read(LAST_FULL_KEY) || "") || {};
  let pending = templates.filter((t) => doneMap[telHash(t.tel)] !== todayStr());
  if (!argRaw && pending.length > 1) pending = [pending[0]];
  if (!pending.length) {
    log("所有号码今日已跑完，跳过");
    notify("中国移动今日已运行（多号）", "全部 " + templates.length + " 个号码今日已完成，跳过");
    $done();
    return;
  }
  log("已保存号码 " + templates.length + "，待跑 " + pending.length + ": " + pending.map((t) => String(t.tel).slice(-4)).join(","));
  const all = [];
  for (const tpl of pending) {
    try {
      for (const l of await runCheckin(tpl)) all.push(l);
      doneMap[telHash(tpl.tel)] = todayStr();
      $persistentStore.write(JSON.stringify(doneMap), LAST_FULL_KEY);
    } catch (e) {
      all.push("尾号" + String(tpl.tel).slice(-4) + "：签到失败：" + e.message);
      log("签到失败 尾号" + String(tpl.tel).slice(-4) + ": " + e.message);
    }
    await sleep(3000);
  }
  notify("中国移动签到完成（多号）", all.join("\n"));
  log(all.join(" | "));
  $done();
}

main();
