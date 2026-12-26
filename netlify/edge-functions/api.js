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
const SITE = "lmqdd-deepseek.netlify.app";
const SITE_ORIGIN = "https://" + SITE;

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_OUTPUT_TOKENS = 65536;

import { getStore } from "@netlify/blobs";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": SITE_ORIGIN,
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Api-Key, Anthropic-Version, Anthropic-Beta, Accept, X-Requested-With",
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
  const siteID = envGet("SITE_ID") || "3b0a01bb-effd-4b11-a22f-a9cea59afd63";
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

async function proxyV1(request, url) {
  const apiKey = envGet("GINKA_API_KEY");
  if (!apiKey) return json({ error: { message: "服务端没有配置 Key", type: "config_error" } }, 500);

  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.delete("content-length");
  headers.delete("x-api-key");
  headers.delete("authorization");
  headers.delete("accept-encoding");
  headers.delete("cookie");
  headers.set("x-api-key", apiKey);
  headers.set("Authorization", "Bearer " + apiKey);

  const init = { method: request.method, headers, redirect: "manual" };

  if (request.method !== "GET" && request.method !== "HEAD") {
    const body = await readBodyLimited(request);
    if (body.tooLarge) {
      return json({ error: { message: "请求体太大（上限 2MB）", type: "payload_too_large" } }, 413);
    }
    init.body = clampOutputTokens(body.text);
    headers.delete("content-encoding");
  }

  let upstream;
  try {
    upstream = await fetch(upstreamBase() + url.pathname + url.search, init);
  } catch (e) {
    return json({ error: { message: "上游请求失败", type: "proxy_error" } }, 502);
  }

  if (!upstream.ok) {
    try { await upstream.body?.cancel(); } catch (e) {}
    return json(sanitizeError(upstream.status), upstream.status);
  }

  const outHeaders = new Headers(upstream.headers);
  outHeaders.delete("content-length");
  outHeaders.delete("content-encoding");
  outHeaders.delete("transfer-encoding");
  outHeaders.delete("connection");
  for (const [k, v] of Object.entries(CORS_HEADERS)) outHeaders.set(k, v);

  return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: outHeaders });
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

/* ===== 入口：网页随便进，接口有防护 ===== */

export default async (request, context) => {
  const url = new URL(request.url);

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const isApi = url.pathname.startsWith("/v1/") || url.pathname === "/api/search" || url.pathname === "/api/read";

  if (!isApi) return context.next();

  if (url.pathname === "/api/read") {
    if (!fromSitePage(request, url)) {
      return json({ error: { message: "unauthorized", type: "auth_error" } }, 401);
    }
    return handleRead(url);
  }

  if (!fromSitePage(request, url)) {
    return json({ error: { message: "unauthorized", type: "auth_error" } }, 401);
  }

  const limited = await checkRateLimit(request);
  if (limited) return limited;

  if (url.pathname === "/api/search") return handleSearch(url);
  return proxyV1(request, url);
};

export const config = { path: "/*" };
