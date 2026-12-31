// Netlify Edge Function：DeepSeek 代理
//
// 目标：网页打开就能聊，不搞登录/口令/专属链接。
// 防护只针对「恶意刷」：
//   - 只接受本站页面发起的 /v1/* 请求（curl 之类的直接调会被挡，属于轻量过滤，不是鉴权）
//   - 单 IP 突发 / 每小时限流 + 全站每日兜底
//   - 请求体 ≤ 2MB，输出 token 上限 8192
//   - 上游报错统一改写，不回显内部信息
//   - CORS 只允许本站

const DEFAULT_UPSTREAM = "https://api.ginka.cloud";
const SITE = "lmqdd-ds.netlify.app";
const SITE_ORIGIN = "https://" + SITE;

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_OUTPUT_TOKENS = 65536;

import { getStore } from "@netlify/blobs";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": SITE_ORIGIN,
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Api-Key, Anthropic-Version, Anthropic-Beta, Accept, X-Requested-With, X-Ds-Pow-Response, X-Ds-Route",
  "Access-Control-Expose-Headers": "X-Lmqdd-Route",
  "Access-Control-Max-Age": "86400",
  Vary: "Origin"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS
    }
  });
}

function envGet(name) {
  try {
    if (typeof Netlify !== "undefined" && Netlify.env && Netlify.env.get) return Netlify.env.get(name) || "";
  } catch (e) {}
  try {
    return Deno.env.get(name) || "";
  } catch (e) {
    return "";
  }
}

function envNum(name, fallback) {
  const v = Number(envGet(name));
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

/* ===== 轻量过滤：只让本站页面发起的请求通过 ===== */

function fromSitePage(request, url) {
  const sfs = (request.headers.get("sec-fetch-site") || "").toLowerCase();
  if (sfs === "same-origin" || sfs === "same-site") return true;
  const sameHost = (value) => {
    if (!value) return false;
    try {
      return new URL(value).host === url.host;
    } catch (e) {
      return false;
    }
  };
  if (sameHost(request.headers.get("origin"))) return true;
  if (sameHost(request.headers.get("referer"))) return true;
  return false;
}

/* ===== 限流 ===== */

const memCounters = new Map();

function clientIp(request) {
  const direct = request.headers.get("x-nf-client-connection-ip");
  if (direct) return direct.trim();
  const fwd = request.headers.get("x-forwarded-for") || "";
  return (fwd.split(",")[0] || "unknown").trim();
}

let limiterStore = null;
function getLimiterStore() {
  if (limiterStore) return limiterStore;
  const token = envGet("BLOBS_TOKEN");
  const siteID = envGet("SITE_ID") || "95ec395f-1386-4a6d-b457-3bb15c0857e5";
  if (!token) return null;
  try {
    limiterStore = getStore({ name: "lmqdd-ratelimit", siteID, token, consistency: "strong" });
  } catch (e) {
    limiterStore = null;
  }
  return limiterStore;
}

/** 全站每日兜底用，高并发下计数偏少，属于宽松保险 */
async function bumpShared(key, windowMs) {
  const store = getLimiterStore();
  if (!store) throw new Error("no store");
  const windowStart = Math.floor(Date.now() / windowMs) * windowMs;
  for (let attempt = 0; attempt < 4; attempt++) {
    const entry = await store.getWithMetadata(key, { type: "json" });
    const rec = entry && entry.data && entry.data.ws === windowStart ? entry.data : { ws: windowStart, n: 0 };
    rec.n += 1;
    const res = await store.setJSON(key, rec, entry ? { onlyIfMatch: entry.etag } : { onlyIfNew: true });
    if (res && res.modified) return { count: rec.n, windowStart };
  }
  return { count: 1, windowStart };
}

function tooMany(retryAfterSec) {
  return new Response(
    JSON.stringify({ error: { message: "请求太频繁了，稍后再试", type: "rate_limited" } }),
    {
      status: 429,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Retry-After": String(retryAfterSec),
        ...CORS_HEADERS
      }
    }
  );
}

async function checkRateLimit(request) {
  const ip = clientIp(request);
  const burstMax = envNum("RL_IP_BURST", 20);
  const hourMax = envNum("RL_IP_HOUR", 400);
  const perDayAll = envNum("RL_ALL_PER_DAY", 20000);

  const now = Date.now();
  const rec = memCounters.get(ip) || { hits: [], hour: [] };
  rec.hits = rec.hits.filter((t) => now - t < 10 * 1000);
  rec.hour = rec.hour.filter((t) => now - t < 60 * 60 * 1000);
  rec.hits.push(now);
  rec.hour.push(now);
  memCounters.set(ip, rec);
  if (memCounters.size > 5000) memCounters.clear();

  if (rec.hits.length > burstMax) return tooMany(10);
  if (rec.hour.length > hourMax) return tooMany(3600);

  try {
    const day = 24 * 60 * 60 * 1000;
    const allDay = await bumpShared("g:d", day);
    if (allDay.count > perDayAll) {
      return tooMany(Math.max(1, Math.ceil((allDay.windowStart + day - now) / 1000)));
    }
  } catch (e) {
    // Blobs 不可用时不阻塞正常使用
  }

  return null;
}

/* ===== 请求体 & 输出上限 ===== */

async function readBodyLimited(request) {
  const declared = Number(request.headers.get("content-length") || 0);
  if (declared && declared > MAX_BODY_BYTES) return { tooLarge: true };
  if (!request.body) return { text: "" };

  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      try { await reader.cancel(); } catch (e) {}
      return { tooLarge: true };
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(size);
  let offset = 0;
  for (const c of chunks) {
    buf.set(c, offset);
    offset += c.byteLength;
  }
  return { text: new TextDecoder().decode(buf) };
}

function clampOutputTokens(bodyText) {
  if (!bodyText) return bodyText;
  let obj;
  try { obj = JSON.parse(bodyText); } catch (e) { return bodyText; }
  if (!obj || typeof obj !== "object") return bodyText;

  let changed = false;

  // 上游只认 user / assistant 两种 role；前端在「不联网搜索」路径会把
  // latest_reminder 这类角色原样发过来，导致上游 422（表现为「回复空气」）。
  if (Array.isArray(obj.messages)) {
    for (const m of obj.messages) {
      if (m && typeof m.role === "string" && m.role !== "user" && m.role !== "assistant") {
        m.role = "user";
        changed = true;
      }
    }
  }

  // 前端默认给的 max_tokens 偏小（1024 / 2048），会提前把回答截断。
  // 这里统一抬到 8192，允许长回答；超大值再压回上限。
  const FLOOR = 8192;
  for (const key of ["max_tokens", "max_completion_tokens", "max_output_tokens"]) {
    if (key in obj) {
      const v = Number(obj[key]);
      if (!Number.isFinite(v)) continue;
      if (v < FLOOR) {
        obj[key] = FLOOR;
        changed = true;
      } else if (v > MAX_OUTPUT_TOKENS) {
        obj[key] = MAX_OUTPUT_TOKENS;
        changed = true;
      }
    }
  }
  return changed ? JSON.stringify(obj) : bodyText;
}

/* ===== 代理 ===== */

function upstreamBase() {
  return String(envGet("UPSTREAM") || DEFAULT_UPSTREAM).replace(/\/+$/, "");
}

function sanitizeError(status) {
  const map = {
    400: "请求格式不正确",
    401: "服务端的 Key 无效或已失效",
    403: "上游拒绝访问",
    404: "接口不存在",
    429: "上游限流，请稍后再试",
    500: "上游内部错误",
    502: "上游暂时不可用",
    503: "上游暂时不可用"
  };
  return { error: { message: map[status] || "上游返回错误（" + status + "）", type: "upstream_error", status } };
}

/* ===== 线路配置 =====
   线路1：UPSTREAM（默认 api.ginka.cloud）+ GINKA_API_KEY，模型不变（即原来的线路）
   线路2：同线路1，但 Key 换成 GINKA_API_KEY_2，其他不变
   线路3：DeepSeek 官方 Anthropic 兼容端点 + DEEPSEEK_API_KEY，模型强制 deepseek-flash
   Auto：按 1 → 2 → 3 依次尝试，某个线路报错（网络失败 / 非 2xx）才切下一个 */

const DEEPSEEK_OFFICIAL_BASE = "https://api.deepseek.com/anthropic";
const DEEPSEEK_MODEL_DEFAULT = "deepseek-flash";

function normalizeRoute(v) {
  const s = String(v || "").trim().toLowerCase();
  if (s === "1" || s === "2" || s === "3") return s;
  return "auto";
}

function proxyRoutes() {
  const base1 = upstreamBase();
  const base2 = String(envGet("UPSTREAM_2") || base1).replace(/\/+$/, "");
  const base3 = String(envGet("DEEPSEEK_UPSTREAM") || DEEPSEEK_OFFICIAL_BASE).replace(/\/+$/, "");
  return {
    "1": { id: "1", base: base1, key: envGet("GINKA_API_KEY"), model: "" },
    "2": { id: "2", base: base2, key: envGet("GINKA_API_KEY_2"), model: "" },
    "3": {
      id: "3",
      base: base3,
      key: envGet("DEEPSEEK_API_KEY"),
      model: String(envGet("DEEPSEEK_MODEL") || DEEPSEEK_MODEL_DEFAULT)
    }
  };
}

function withModelOverride(bodyText, model) {
  if (!bodyText || !model) return bodyText;
  let obj;
  try { obj = JSON.parse(bodyText); } catch (e) { return bodyText; }
  if (!obj || typeof obj !== "object") return bodyText;
  if (obj.model === model) return bodyText;
  obj.model = model;
  return JSON.stringify(obj);
}

async function proxyV1(request, url) {
  const requested = normalizeRoute(request.headers.get("x-ds-route"));
  const routes = proxyRoutes();
  const order = requested === "auto" ? ["1", "2", "3"] : [requested];

  // 请求体只读一次；自动切换线路时复用
  let bodyText = "";
  if (request.method !== "GET" && request.method !== "HEAD") {
    const body = await readBodyLimited(request);
    if (body.tooLarge) {
      return json({ error: { message: "请求体太大（上限 2MB）", type: "payload_too_large" } }, 413);
    }
    bodyText = clampOutputTokens(body.text);
  }

  let lastFailure = null;

  for (const id of order) {
    const route = routes[id];
    if (!route || !route.key) {
      lastFailure = {
        status: 500,
        payload: { error: { message: "服务端没有配置该线路的 Key", type: "config_error" } }
      };
      continue;
    }

    const headers = new Headers(request.headers);
    headers.delete("host");
    headers.delete("content-length");
    headers.delete("content-encoding");
    headers.delete("x-api-key");
    headers.delete("authorization");
    headers.delete("accept-encoding");
    headers.delete("cookie");
    headers.delete("x-ds-route");
    headers.delete("origin");
    headers.delete("referer");
    headers.set("x-api-key", route.key);
    headers.set("Authorization", "Bearer " + route.key);

    const init = { method: request.method, headers, redirect: "manual" };
    if (request.method !== "GET" && request.method !== "HEAD") {
      init.body = withModelOverride(bodyText, route.model);
    }

    let upstream;
    try {
      upstream = await fetch(route.base + url.pathname + url.search, init);
    } catch (e) {
      lastFailure = { status: 502, payload: { error: { message: "上游请求失败", type: "proxy_error" } } };
      continue;
    }

    if (!upstream.ok) {
      try { await upstream.body?.cancel(); } catch (e) {}
      lastFailure = { status: upstream.status, payload: sanitizeError(upstream.status) };
      continue;
    }

    const outHeaders = new Headers(upstream.headers);
    outHeaders.delete("content-length");
    outHeaders.delete("content-encoding");
    outHeaders.delete("transfer-encoding");
    outHeaders.delete("connection");
    outHeaders.set("x-lmqdd-route", route.id);
    for (const [k, v] of Object.entries(CORS_HEADERS)) outHeaders.set(k, v);

    return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: outHeaders });
  }

  const fail = lastFailure || {
    status: 502,
    payload: { error: { message: "线路全部不可用", type: "proxy_error" } }
  };
  return json(fail.payload, fail.status);
}

/* ===== 搜索 ===== */

function decodeXml(s) {
  return String(s || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&#(\d+);/g, (m, n) => {
      try { return String.fromCharCode(Number(n)); } catch (e) { return m; }
    })
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
}

function pickTag(block, tag) {
  const r = new RegExp("<" + tag + ">([\\s\\S]*?)<\\/" + tag + ">");
  const m = r.exec(block);
  return m ? decodeXml(m[1]) : "";
}

function parseRss(xml) {
  const out = [];
  const re = /<item>([\s\S]*?)<\/item>/g;
  let m;
  while ((m = re.exec(xml))) {
    const title = pickTag(m[1], "title");
    const url = pickTag(m[1], "link");
    const snippet = pickTag(m[1], "description");
    if (title && url) out.push({ title, url, snippet, date: pickTag(m[1], "pubDate") });
  }
  return out;
}

function normalizeResults(list, urlKey, titleKey, snippetKey, dateKey) {
  const out = [];
  (Array.isArray(list) ? list : []).forEach((x) => {
    if (!x) return;
    const url = x[urlKey] || x.url || x.link || "";
    const title = x[titleKey] || x.title || "";
    const snippet = x[snippetKey] || x.snippet || x.description || x.content || "";
    const date = dateKey ? (x[dateKey] || "") : (x.published || x.published_at || x.date || "");
    if (!url || !title) return;
    out.push({
      title: String(title).slice(0, 200),
      url: String(url),
      snippet: String(snippet).replace(/\s+/g, " ").slice(0, 500),
      date: String(date || "").slice(0, 60)
    });
  });
  return out;
}

async function fetchText(url, ms) {
  const res = await fetch(url, {
    method: "GET",
    headers: { Accept: "application/json, text/plain, */*", "User-Agent": "Mozilla/5.0" },
    signal: AbortSignal.timeout(ms || 15000)
  });
  if (!res.ok) throw new Error("HTTP " + res.status);
  return await res.text();
}

async function fetchJSON(url, ms) {
  return JSON.parse(await fetchText(url, ms));
}

async function searchPkgforge(q) {
  const j = await fetchJSON("https://search.web.pkgforge.dev/search?q=" + encodeURIComponent(q) + "&count=6", 15000);
  return normalizeResults(j && j.results, "url", "title", "snippet", "published");
}

async function searchScaff(q) {
  const j = await fetchJSON("https://search.scaff.dev/api/search?q=" + encodeURIComponent(q) + "&num=6&lang=all", 15000);
  return normalizeResults(j && j.results, "url", "title", "snippet", "published");
}

async function searchFreeSerp(q) {
  const j = await fetchJSON("https://freeserp.ai/api.php?index=web&q=" + encodeURIComponent(q) + "&size=6", 15000);
  return normalizeResults(j && j.results, "url", "title", "snippet", "published_at");
}

async function searchBing(q) {
  const xml = await fetchText("https://cn.bing.com/search?q=" + encodeURIComponent(q) + "&format=rss&count=8", 12000);
  return parseRss(xml);
}

function webSearch(q) {
  const primary = [searchPkgforge, searchScaff];
  const secondary = [searchFreeSerp, searchBing];
  return new Promise((resolve) => {
    let settled = false;
    let pending = primary.length;

    function finish(results) {
      if (settled) return;
      if (results && results.length) {
        settled = true;
        resolve(results.slice(0, 6));
      } else if (--pending === 0) {
        runSecondary();
      }
    }

    async function runSecondary() {
      for (const p of secondary) {
        try {
          const r = await p(q);
          if (r && r.length) {
            if (!settled) { settled = true; resolve(r.slice(0, 6)); }
            return;
          }
        } catch (e) {}
      }
      if (!settled) { settled = true; resolve([]); }
    }

    primary.forEach((p) => {
      p(q).then(finish).catch(() => finish([]));
    });

    setTimeout(() => {
      if (!settled) { settled = true; resolve([]); }
    }, 15000);
  });
}

const searchCache = new Map();

async function handleSearch(url) {
  const q = String(url.searchParams.get("q") || "").trim().slice(0, 200);
  if (!q) return json({ error: { message: "缺少 q 参数" } }, 400);
  const key = q.toLowerCase();
  const now = Date.now();
  const cached = searchCache.get(key);
  if (cached && cached.expires > now) {
    return json({ query: q, results: cached.results, cached: true });
  }
  const results = await webSearch(q);
  if (searchCache.size > 100) searchCache.clear();
  searchCache.set(key, { results, expires: now + 5 * 60 * 1000 });
  return json({ query: q, results, cached: false });
}

/* ===== 网页正文抓取（给「浏览页面」用） ===== */

function isPrivateHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (h.includes(":") || h.startsWith("[")) return true;
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const p = m.slice(1).map(Number);
    if (p[0] === 10 || p[0] === 127 || p[0] === 0) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
  }
  return false;
}

/** 从响应头 / HTML 里猜编码（国内很多老站点还是 GB2312） */
function detectCharset(contentType, head) {
  const fromHeader = String(contentType || "").match(/charset=["']?([a-z0-9_-]+)/i);
  if (fromHeader) return fromHeader[1].toLowerCase();

  const fromMeta =
    String(head || "").match(/<meta[^>]+charset=["']?([a-z0-9_-]+)/i) ||
    String(head || "").match(/<meta[^>]+content=["'][^"']*charset=([a-z0-9_-]+)/i);
  if (fromMeta) return fromMeta[1].toLowerCase();

  return "";
}

/** 用指定编码解码；gb2312/gbk 这类走 gb18030 超集，避免生僻字变方块 */
function decodeWith(buf, charset) {
  let cs = charset;
  if (!cs) return new TextDecoder("utf-8").decode(buf);
  if (cs === "gb2312" || cs === "gbk" || cs === "gb18030" || cs === "x-gbk" || cs === "cp936") cs = "gb18030";
  if (cs === "big5" || cs === "big5-hkscs") cs = "big5";
  try {
    return new TextDecoder(cs).decode(buf);
  } catch (e) {
    return new TextDecoder("utf-8").decode(buf);
  }
}

/** 判断解码结果是不是明显乱码 */
function looksGarbled(text) {
  if (!text) return false;
  const bad = (text.match(/\uFFFD/g) || []).length;
  // 常见 UTF-8 当成 GBK 解出来的“锟斤拷/烫烫烫”之类
  const weird = (text.match(/锟斤拷|烫烫烫|屯屯屯|ï¿½|Ã¤|Ã¥|Ã©|â€|ã€/g) || []).length;
  return bad > 3 || weird > 3;
}

function decodeHtmlBytes(buf, contentType) {
  const headBytes = buf.subarray(0, 4000);
  let charset = detectCharset(contentType, decodeWith(headBytes, "utf-8"));
  let text = decodeWith(buf, charset || "utf-8");

  if (charset && looksGarbled(text) === false) return text;

  // 头里没写编码，或写错了：用启发式重新判定
  if (looksGarbled(text)) {
    const alt = decodeWith(buf, "gb18030");
    if (!looksGarbled(alt)) return alt;
    const alt2 = decodeWith(buf, "big5");
    if (!looksGarbled(alt2)) return alt2;
  }
  return text;
}

function htmlToText(html) {  let s = String(html || "");
  s = s.replace(/<!--[\s\S]*?-->/g, " ");
  s = s.replace(/<(script|style|noscript|svg|iframe|template)[\s\S]*?<\/\1>/gi, " ");
  s = s.replace(/<br\s*\/?>/gi, "\n");
  s = s.replace(/<\/?(p|div|section|article|header|footer|li|h[1-6]|tr|table)[^>]*>/gi, "\n");
  s = s.replace(/<[^>]+>/g, " ");
  s = s
    .replace(/&nbsp;/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&#(\d+);/g, (m, n) => {
      try { return String.fromCharCode(Number(n)); } catch (e) { return m; }
    })
    .replace(/&amp;/g, "&");
  s = s.replace(/[ \t\u00a0]+/g, " ").replace(/\n\s*\n\s*\n+/g, "\n\n").trim();
  return s;
}

async function handleRead(url) {
  const raw = String(url.searchParams.get("url") || "").trim();
  let target;
  try {
    target = new URL(raw);
  } catch (e) {
    return json({ error: { message: "链接无效" } }, 400);
  }
  if (!/^https?:$/.test(target.protocol)) {
    return json({ error: { message: "只支持 http/https 链接" } }, 400);
  }
  if (isPrivateHost(target.hostname)) {
    return json({ error: { message: "不允许访问该地址" } }, 400);
  }

  let res;
  try {
    res = await fetch(target.toString(), {
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36",
        Accept: "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"
      },
      redirect: "follow",
      signal: AbortSignal.timeout(20000)
    });
  } catch (e) {
    return json({ error: { message: "打开页面失败" } }, 502);
  }

  if (!res.ok) return json({ error: { message: "页面返回 " + res.status } }, 502);

  const type = (res.headers.get("content-type") || "").toLowerCase();
  const isText = type.includes("text/html") || type.includes("text/plain") || type.includes("xml") || type === "";
  if (!isText) return json({ error: { message: "不是网页内容" } }, 415);

  let body = "";
  try {
    const buf = new Uint8Array(await res.arrayBuffer());
    body = decodeHtmlBytes(buf, type).slice(0, 4000000);
  } catch (e) {
    return json({ error: { message: "读取页面失败" } }, 502);
  }

  let title = "";
  const t = body.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (t) title = htmlToText(t[1]).slice(0, 120);
  if (!title) {
    const h1 = body.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i);
    if (h1) title = htmlToText(h1[1]).slice(0, 120);
  }
  if (!title) title = target.hostname;

  let published = "";
  const meta = body.match(/property=["']article:published_time["'][^>]*content=["']([^"']+)["']/i)
    || body.match(/name=["'](?:pubdate|publishdate|date)["'][^>]*content=["']([^"']+)["']/i);
  if (meta) published = meta[1].slice(0, 40);

  const text = htmlToText(body).slice(0, 20000);

  return json({
    url: target.toString(),
    title,
    published_at: published,
    length: text.length,
    text
  });
}

/* ===== PoW（仿 DeepSeek 网页版：每次对话前解一次 DeepSeekHashV1 证明） ===== */
// 流程：浏览器 POST /api/v0/chat/create_pow_challenge 拿到 challenge/salt/difficulty/expire_at
//       → 用 WASM 求解（sha3_wasm_bg.wasm，DeepSeekHashV1 = SHA3-256 跳过 round 0，只跑 1..23 轮）
//       → base64(JSON) 放进 x-ds-pow-response 请求头
// 本文件负责：签 challenge、验签、验哈希、校验过期（300 秒）、一次性（用过即废，复用 → 40301）。
//
// 说明：challenge 的元数据（expire_at / difficulty）以「随机串.过期时间.难度」的形式放在 salt 里，
// 并全部纳入 HMAC 签名，所以校验不依赖跨 isolate 的临时存储；
// 「一次性」用 Netlify Blobs 的 onlyIfNew 原子写入做已用标记（无 Blobs 时退回内存）。

const powTextEncoder = new TextEncoder();
const powMask = (1n << 64n) - 1n;

const POW_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

function powRotl64(v, k) {
  if (k === 0) return v & powMask;
  return ((v << BigInt(k)) | (v >> BigInt(64 - k))) & powMask;
}

function powKeccakF23(s) {
  let [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23, a24] = s;

  for (let r = 1; r < 24; r++) {
    const c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
    const c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
    const c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
    const c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
    const c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
    const d0 = c4 ^ powRotl64(c1, 1);
    const d1 = c0 ^ powRotl64(c2, 1);
    const d2 = c1 ^ powRotl64(c3, 1);
    const d3 = c2 ^ powRotl64(c4, 1);
    const d4 = c3 ^ powRotl64(c0, 1);

    a0 ^= d0; a5 ^= d0; a10 ^= d0; a15 ^= d0; a20 ^= d0;
    a1 ^= d1; a6 ^= d1; a11 ^= d1; a16 ^= d1; a21 ^= d1;
    a2 ^= d2; a7 ^= d2; a12 ^= d2; a17 ^= d2; a22 ^= d2;
    a3 ^= d3; a8 ^= d3; a13 ^= d3; a18 ^= d3; a23 ^= d3;
    a4 ^= d4; a9 ^= d4; a14 ^= d4; a19 ^= d4; a24 ^= d4;

    const b0 = a0;
    const b10 = powRotl64(a1, 1);
    const b20 = powRotl64(a2, 62);
    const b5 = powRotl64(a3, 28);
    const b15 = powRotl64(a4, 27);
    const b16 = powRotl64(a5, 36);
    const b1 = powRotl64(a6, 44);
    const b11 = powRotl64(a7, 6);
    const b21 = powRotl64(a8, 55);
    const b6 = powRotl64(a9, 20);
    const b7 = powRotl64(a10, 3);
    const b17 = powRotl64(a11, 10);
    const b2 = powRotl64(a12, 43);
    const b12 = powRotl64(a13, 25);
    const b22 = powRotl64(a14, 39);
    const b23 = powRotl64(a15, 41);
    const b8 = powRotl64(a16, 45);
    const b18 = powRotl64(a17, 15);
    const b3 = powRotl64(a18, 21);
    const b13 = powRotl64(a19, 8);
    const b14 = powRotl64(a20, 18);
    const b24 = powRotl64(a21, 2);
    const b9 = powRotl64(a22, 61);
    const b19 = powRotl64(a23, 56);
    const b4 = powRotl64(a24, 14);

    a0 = (b0 ^ (~b1 & b2)) & powMask;
    a1 = (b1 ^ (~b2 & b3)) & powMask;
    a2 = (b2 ^ (~b3 & b4)) & powMask;
    a3 = (b3 ^ (~b4 & b0)) & powMask;
    a4 = (b4 ^ (~b0 & b1)) & powMask;
    a5 = (b5 ^ (~b6 & b7)) & powMask;
    a6 = (b6 ^ (~b7 & b8)) & powMask;
    a7 = (b7 ^ (~b8 & b9)) & powMask;
    a8 = (b8 ^ (~b9 & b5)) & powMask;
    a9 = (b9 ^ (~b5 & b6)) & powMask;
    a10 = (b10 ^ (~b11 & b12)) & powMask;
    a11 = (b11 ^ (~b12 & b13)) & powMask;
    a12 = (b12 ^ (~b13 & b14)) & powMask;
    a13 = (b13 ^ (~b14 & b10)) & powMask;
    a14 = (b14 ^ (~b10 & b11)) & powMask;
    a15 = (b15 ^ (~b16 & b17)) & powMask;
    a16 = (b16 ^ (~b17 & b18)) & powMask;
    a17 = (b17 ^ (~b18 & b19)) & powMask;
    a18 = (b18 ^ (~b19 & b15)) & powMask;
    a19 = (b19 ^ (~b15 & b16)) & powMask;
    a20 = (b20 ^ (~b21 & b22)) & powMask;
    a21 = (b21 ^ (~b22 & b23)) & powMask;
    a22 = (b22 ^ (~b23 & b24)) & powMask;
    a23 = (b23 ^ (~b24 & b20)) & powMask;
    a24 = (b24 ^ (~b20 & b21)) & powMask;

    a0 = (a0 ^ POW_RC[r]) & powMask;
  }

  s[0] = a0; s[1] = a1; s[2] = a2; s[3] = a3; s[4] = a4;
  s[5] = a5; s[6] = a6; s[7] = a7; s[8] = a8; s[9] = a9;
  s[10] = a10; s[11] = a11; s[12] = a12; s[13] = a13; s[14] = a14;
  s[15] = a15; s[16] = a16; s[17] = a17; s[18] = a18; s[19] = a19;
  s[20] = a20; s[21] = a21; s[22] = a22; s[23] = a23; s[24] = a24;
}

function powBytesToBigIntLE(bytes, off) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(bytes[off + i]);
  return v;
}

/** DeepSeekHashV1：SHA3-256 跳过 Keccak-f round 0（只跑 rounds 1..23） */
function deepseekHashV1(data) {
  const rate = 136;
  const s = new Array(25).fill(0n);
  let off = 0;

  while (off + rate <= data.length) {
    for (let i = 0; i < rate / 8; i++) s[i] ^= powBytesToBigIntLE(data, off + i * 8);
    powKeccakF23(s);
    off += rate;
  }

  const final = new Uint8Array(rate);
  final.set(data.subarray(off), 0);
  final[data.length - off] = 0x06;
  final[rate - 1] |= 0x80;
  for (let i = 0; i < rate / 8; i++) s[i] ^= powBytesToBigIntLE(final, i * 8);
  powKeccakF23(s);

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let v = s[i];
    for (let j = 0; j < 8; j++) {
      out[i * 8 + j] = Number(v & 0xffn);
      v >>= 8n;
    }
  }
  return out;
}

function powHex(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function powRandomHex(nBytes) {
  const b = new Uint8Array(nBytes);
  crypto.getRandomValues(b);
  return powHex(b);
}

function powRandomInt(max) {
  const b = new Uint32Array(1);
  crypto.getRandomValues(b);
  return b[0] % max;
}

function powSecret() {
  return envGet("POW_SECRET") || ("lmqdd-pow|" + envGet("GINKA_API_KEY"));
}

async function powHmacHex(message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(powSecret()), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
  return powHex(sig);
}

function powSafeEqual(a, b) {
  a = String(a || "");
  b = String(b || "");
  if (!a || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

const POW_TTL_MS = 300 * 1000;
const POW_DIFFICULTY_DEFAULT = 144000;
const POW_DIFFICULTY_MAX = 2000000;

/** salt 里带元数据：<随机hex>.<expire_at>.<difficulty>；全部字段都进 HMAC 签名 */
function powPackSalt(expireAt, difficulty) {
  return powRandomHex(16) + "." + expireAt + "." + difficulty;
}

function powParseSalt(salt) {
  const m = /^([0-9a-f]{16,64})\.(\d{10,16})\.(\d{1,7})$/.exec(salt);
  if (!m) return null;
  const expireAt = Number(m[2]);
  const difficulty = Number(m[3]);
  if (!Number.isSafeInteger(expireAt) || !Number.isFinite(difficulty)) return null;
  if (difficulty <= 0 || difficulty > POW_DIFFICULTY_MAX) return null;
  return { expireAt, difficulty };
}

async function powSign(challenge, salt, expireAt, difficulty, targetPath) {
  return powHmacHex([challenge, salt, expireAt, difficulty, targetPath].join("|"));
}

const POW_MEM_USED = new Map();

/** 返回 true = 首次使用；false = 已经用过（重放） */
async function powMarkUsed(challenge, expireAt) {
  const key = "powu:" + String(challenge).toLowerCase();
  const keepUntil = Math.min(expireAt + 60 * 1000, Date.now() + 60 * 60 * 1000);

  const store = getLimiterStore();
  if (store) {
    try {
      const res = await store.setJSON(key, { exp: keepUntil }, { onlyIfNew: true });
      if (res && res.modified === true) return true;
      if (res && res.modified === false) return false;
    } catch (e) {
      // 存储不可用时退回内存
    }
  }

  const now = Date.now();
  if (POW_MEM_USED.size > 2000) {
    for (const [k, exp] of POW_MEM_USED) {
      if (exp <= now) POW_MEM_USED.delete(k);
    }
  }
  if (POW_MEM_USED.has(key)) return false;
  POW_MEM_USED.set(key, keepUntil);
  return true;
}

function powError(detail) {
  return new Response(JSON.stringify({
    code: 40301,
    msg: "INVALID_POW_RESPONSE",
    error: {
      code: 40301,
      message: "INVALID_POW_RESPONSE",
      type: "pow_error",
      detail: detail || ""
    }
  }), {
    status: 403,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS
    }
  });
}

async function handleCreatePowChallenge(request) {
  try {
    let targetPath = "/api/v0/chat/completion";
    try {
      const body = await readBodyLimited(request);
      if (body && body.tooLarge) return json({ code: 41300, msg: "POW_CHALLENGE_FAILED" }, 413);
      if (body && body.text) {
        const obj = JSON.parse(body.text);
        if (obj && typeof obj.target_path === "string" && obj.target_path.trim()) {
          targetPath = obj.target_path.trim().slice(0, 200);
        }
      }
    } catch (e) {}

    const difficulty = Math.min(
      POW_DIFFICULTY_MAX,
      Math.max(1, Math.floor(envNum("POW_DIFFICULTY", POW_DIFFICULTY_DEFAULT)))
    );
    const expireAt = Date.now() + POW_TTL_MS;
    const salt = powPackSalt(expireAt, difficulty);
    const answer = powRandomInt(difficulty);
    const prefix = salt + "_" + expireAt + "_";
    const challenge = powHex(deepseekHashV1(powTextEncoder.encode(prefix + answer)));
    const signature = await powSign(challenge, salt, expireAt, difficulty, targetPath);

    const ch = {
      algorithm: "DeepSeekHashV1",
      challenge,
      salt,
      difficulty,
      expire_at: expireAt,
      signature
    };
    return json({
      code: 0,
      msg: "",
      data: { biz_code: 0, biz_msg: "", biz_data: { challenge: ch } }
    });
  } catch (e) {
    return json({ code: 50000, msg: "POW_CHALLENGE_FAILED" }, 500);
  }
}

async function verifyPow(request) {
  const raw = request.headers.get("x-ds-pow-response") || "";
  if (!raw) return powError("missing header");

  let p = null;
  try {
    const bin = atob(raw.trim());
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    p = JSON.parse(new TextDecoder().decode(bytes));
  } catch (e) {
    return powError("bad payload");
  }
  if (!p || typeof p !== "object" || p.algorithm !== "DeepSeekHashV1") return powError("bad algorithm");

  const challenge = String(p.challenge || "").toLowerCase();
  const salt = String(p.salt || "");
  const targetPath = String(p.target_path || "");
  const signature = String(p.signature || "").toLowerCase();
  const answer = Number(p.answer);

  if (!/^[0-9a-f]{64}$/.test(challenge)) return powError("bad challenge");
  if (!salt || salt.length > 200) return powError("bad salt");

  const meta = powParseSalt(salt);
  if (!meta) return powError("bad salt");
  const expireAt = meta.expireAt;
  const difficulty = meta.difficulty;

  // 兼容把 difficulty / expire_at 也塞进应答体的客户端；没有就跳过
  if (p.difficulty !== undefined && Number(p.difficulty) !== difficulty) return powError("difficulty mismatch");
  if (p.expire_at !== undefined && Number(p.expire_at) !== expireAt) return powError("expire_at mismatch");

  if (!Number.isSafeInteger(answer) || answer < 0 || answer >= difficulty) return powError("bad answer");

  const now = Date.now();
  if (expireAt <= now) return powError("expired");
  if (expireAt > now + POW_TTL_MS + 5 * 60 * 1000) return powError("expire_at too far");

  const expectSig = await powSign(challenge, salt, expireAt, difficulty, targetPath);
  if (!powSafeEqual(expectSig, signature)) return powError("bad signature");

  const prefix = salt + "_" + expireAt + "_";
  const calc = powHex(deepseekHashV1(powTextEncoder.encode(prefix + answer)));
  if (calc !== challenge) return powError("hash mismatch");

  const fresh = await powMarkUsed(challenge, expireAt);
  if (!fresh) return powError("replayed");

  return null;
}

/* ===== 入口：网页随便进，接口有防护 ===== */

export default async (request, context) => {
  const url = new URL(request.url);

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const isApi = url.pathname.startsWith("/v1/") || url.pathname === "/api/search" || url.pathname === "/api/read" || url.pathname === "/api/v0/chat/create_pow_challenge";

  if (!isApi) return context.next();

  if (url.pathname === "/api/read") {
    if (!fromSitePage(request, url)) {
      return json({ error: { message: "unauthorized", type: "auth_error" } }, 401);
    }
    return handleRead(url);
  }

  if (url.pathname === "/api/v0/chat/create_pow_challenge") {
    if (!fromSitePage(request, url)) {
      return json({ code: 40100, msg: "unauthorized" }, 401);
    }
    if (request.method !== "POST") {
      return json({ code: 40500, msg: "METHOD_NOT_ALLOWED" }, 405);
    }
    return handleCreatePowChallenge(request);
  }

  if (!fromSitePage(request, url)) {
    return json({ error: { message: "unauthorized", type: "auth_error" } }, 401);
  }

  const limited = await checkRateLimit(request);
  if (limited) return limited;

  if (request.method === "POST" && url.pathname.startsWith("/v1/")) {
    const powFail = await verifyPow(request);
    if (powFail) return powFail;
  }

  if (url.pathname === "/api/search") return handleSearch(url);
  return proxyV1(request, url);
};

export const config = { path: "/*" };
