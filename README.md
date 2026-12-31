# lmqdd-ds · DeepSeek 在线版

一个可以直接打开就用的 DeepSeek 网页聊天服务：

- 前端：单页聊天界面（基于 DeepSeek 官方 chat-demo 改造）
- 后端：Netlify Edge Function 做的同源代理，**API Key 只放在服务端**
- 演示地址：<https://lmqdd-ds.netlify.app>

## 功能

- 流式对话，默认模型 `deepseek-v4.1-flash-1214`（可在 `public/assets/main.4fc5bb07.js` 里改）
- 深度思考 / 智能搜索 开关
- **联网搜索**：按 pkgforge → scaff → freeserp → Bing RSS 依次降级
- **浏览网页**：`read_url` 工具抓取页面并提取正文（自动识别 UTF-8 / GB2312 / GBK / Big5，老站点不乱码）
- 平滑打字机输出：只在检测到上游「攒包」（单块 ≥ 12 字）时启用，正常逐字流原样透传
- 过滤模型误吐出的工具调用标记（DSML），不再显示 `<|...` 乱码
- 长回答保护：`max_tokens` 保底 8192、上限 65536，修复「不开智能搜索时 422 回复空气」（上游不接受 `latest_reminder` 角色，代理里统一转成 `user`）
- **线路选择（设置 → 通用设置 → 主题上方）**：`Auto / 线路1 / 线路2 / 线路3`
  - 线路1：原线路（`api.ginka.cloud` + `GINKA_API_KEY`）
  - 线路2：同线路1，只换 Key（`GINKA_API_KEY_2`）
  - 线路3：DeepSeek 官方 Anthropic 兼容端点（`https://api.deepseek.com/anthropic` + `DEEPSEEK_API_KEY`），模型固定为 `deepseek-flash`
  - Auto：按 1 → 2 → 3 依次尝试，某条线路报错（网络失败 / 非 2xx）才自动切下一条；Key 只在服务端使用，不会下发到浏览器
- **每次对话强制 PoW（仿 DeepSeek 网页版，无登录 / 无邀请码）**：
  - 浏览器先 `POST /api/v0/chat/create_pow_challenge` 拿到 `challenge` / `salt` / `difficulty` / `expire_at`
  - 用 `public/assets/sha3_wasm_bg.wasm` 求解（`DeepSeekHashV1`：SHA3-256 跳过第 0 轮，只跑 1..23 轮），答案放进 `x-ds-pow-response` 请求头
  - 答案一次性使用、300 秒过期；缺失 / 算错 / 过期 / 复用统一返回 `40301 INVALID_POW_RESPONSE`
- 限流与防护：
  - 单 IP 10 秒 20 次 / 每小时 400 次
  - 全站每天 20000 次兜底（Netlify Blobs）
  - 请求体 ≤ 2MB，输出上限 65536
  - 上游错误脱敏，`CORS` 只允许本站
  - `curl` 等非本站页面发起的 `/v1/*` 调用会被拒绝

## 目录

```
public/                       前端页面（纯静态）
  index.html                  页面 + PoW/搜索/浏览/标题等客户端 shim
  assets/                     前端 JS/CSS + sha3_wasm_bg.wasm（PoW 求解用）
netlify/
  edge-functions/api.js       代理：/v1/* 转发、/api/search、/api/read、PoW 签验、限流、角色清洗
netlify.toml                  Netlify 发布配置
local-server.js               本地预览服务器（复用同一个 api.js）
smooth-sse.js                 平滑输出脚本（已内联进 public/index.html，留作源码参考）
```

## 部署到 Netlify

1. 把这个仓库推到你的 Netlify 站点（或 `netlify deploy --prod --dir public`）。
2. 在站点环境变量里设置：

   | 变量 | 说明 |
   |---|---|
   | `GINKA_API_KEY` | 上游 `api.ginka.cloud` 的 Key（**必须**，服务端用） |
   | `UPSTREAM` | 上游地址，默认 `https://api.ginka.cloud` |
   | `GINKA_API_KEY_2` | 线路2 的 Key（与线路1 同上游） |
   | `DEEPSEEK_API_KEY` | 线路3 的官方 DeepSeek Key |
   | `DEEPSEEK_UPSTREAM` | 可选：线路3 上游，默认 `https://api.deepseek.com/anthropic` |
   | `DEEPSEEK_MODEL` | 可选：线路3 模型，默认 `deepseek-flash` |
   | `BLOBS_TOKEN` | 可选但建议：Netlify 个人访问令牌，用于全站每日计数和 PoW 一次性标记（没配则退回单 isolate 内存，重放防护会变弱） |
   | `POW_SECRET` | 可选：PoW 挑战的 HMAC 密钥；默认由服务端 Key 派生，建议单独设置一个随机长字符串 |
   | `POW_DIFFICULTY` | 可选：PoW 难度，默认 `144000` |
   | `RL_IP_BURST` / `RL_IP_HOUR` / `RL_ALL_PER_DAY` | 可选：限流阈值 |

   > `SITE_ID` 是 Netlify 保留变量，会自动注入，不需要手动配置。

3. 重新部署一次让环境变量生效。

## 本地预览

```bash
# 1. 创建 local.env，写入（不要提交到 Git）
GINKA_API_KEY=sk-你的key

# 2. 启动
node local-server.js
# 打开 http://127.0.0.1:8788
```

## 安全提示

- 仓库里**不包含任何密钥、令牌或密码**；Key 只放在 Netlify 环境变量 / 本地 `local.env`。
- 建议在上游平台给这个 Key 设置额度与速率上限，作为最后一道保险。
- 本项目的 `public/` 前端来源于 DeepSeek 官方 chat-demo 的本地化改造，仅供学习与个人使用，相关资源版权归原作者。

## License

MIT（见 `LICENSE`）
