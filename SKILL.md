---
name: chrome-hook-browser
description: >
  Launch Chromium/Chrome via Playwright MCP (chrome-hook) with network hooks,
  multi-slot dual browsers (account A + B without logout), cookie/storage
  persistence, authenticated API requests, and Plan A real-browser CDP attach
  for strict bot protection. Use when the user wants browser automation without
  Browser MCP extension, dual-account testing, Chromium control, request hooking,
  HAR capture, challenge bypass attach, or says /chrome-hook, playwright browser,
  launch chrome, dual browser, slot a/b, browser_open_real, browser_attach.
---

# chrome-hook-browser

General-purpose **multi-slot** browser control for authorized security testing.

**MCP 与本 skill 配套**：操作一律走 `chrome-hook__*` 工具（共 27 个）；本文件是工作流约定。  
底层优先 **patchright**，回退 Playwright；真实 Chrome/Brave 自动探测。

## Prefer this over Browser MCP when

- Need to **launch Chromium/Chrome kernel** (not attach to a random tab)
- Need **two browsers at once** (account A + B, no logout)
- Need **network hooks** (API / auth capture)
- Need **cookie / storage_state** + `browser_request` with jar
- Need **strict bot-protection** path (cold automation fails → Plan A attach)
- Browser MCP extension Connect is flaky

## MCP server

```toml
[mcp_servers.chrome-hook]
command = "python3"
args = ["/ABS/PATH/TO/chrome-hook-mcp/server.py"]  # or ~/.grok/tools/chrome-hook-mcp/server.py
enabled = true
startup_timeout_sec = 45
tool_timeout_sec = 180
# Proxy is optional (off by default). Uncomment to route through Burp / Clash:
# env = { CHROME_HOOK_PROXY = "http://127.0.0.1:8080" }
```

After code upgrade: **restart chrome-hook process** (or Grok session), then `grok mcp doctor chrome-hook`.

路径约定：运行时数据在 `~/.grok/tools/chrome-hook-mcp/`；改 `server.py` 后请同步到该路径并重启 MCP。

## 代理（可选 — 默认直连）

| 项 | 说明 |
|----|------|
| **默认** | **无代理**（直连） |
| **环境变量** | `CHROME_HOOK_PROXY`（可选，例：`http://127.0.0.1:8080` Burp / `7897` Clash） |
| **参数** | `browser_launch(proxy=...)` / `browser_open_real(proxy=...)` |
| **关闭代理** | 不设置即可；或 `proxy="none"` / `CHROME_HOOK_PROXY=none` 覆盖 env |
| **MITM** | 启用代理时自动加证书忽略（Burp/ZAP CA） |
| **Clash 经 Burp** | Chrome → Burp `:8080` → Upstream `7897`（不要直连 7897 若要在 Burp 落盘） |
| **attach 模式** | `cdp_url` **不会改**已开浏览器代理——需在 `browser_open_real(proxy=...)` 时指定 |

```
# 可选：渗透抓包
browser_launch(proxy="http://127.0.0.1:8080", ...)
# 或 MCP env CHROME_HOOK_PROXY=http://127.0.0.1:8080
```

## 会话持久化（**按项目隔离** — 强制）

**禁止**所有站点共用 `auth/a.json`。否则 cookie 会跨站点污染导致挑战循环、登录串号、launch 超时。

| 机制 | 路径 / 行为 |
|------|-------------|
| Chromium profile | `~/.grok/tools/chrome-hook-mcp/profiles/<project>/<slot>/` |
| storage_state | `~/.grok/tools/chrome-hook-mcp/auth/<project>/<slot>.json` |
| Plan A 暖 profile | `~/.grok/tools/chrome-hook-mcp/real-chrome/<project>/<slot>[-brave]/` |
| **project** | `browser_launch(project=...)` 或 `browser_set_project` 或环境变量 `CHROME_HOOK_PROJECT` |
| **auto_restore** | 仅恢复**当前 project** 下的 auth（不跨项目） |
| **auto_save** | close/persist 写回 `auth/<project>/<slot>.json` |

工具：

- `browser_set_project(project="demo")` — 切换命名空间
- `browser_persist(slot=)` — 立刻保存
- `browser_restore(slot=, start_url=)` — 手动恢复
- `browser_storage_save(path="", slot=)` — path 可空，默认写当前 project 的 auth/

### 命名约定

| project 示例 | 用途 |
|--------------|------|
| `demo` / `shop` / `app` | 按目标站点自定短 id（`[a-z0-9_-]`） |
| `default` | 未指定时（不推荐；显式传 project） |

## Multi-slot dual browser（重要）

**不要**「退出 A → 登 B」——服务端可能吊销 token。  
**同一 project 下** 双开 a/b：

```
browser_set_project(project="demo")
# 或直接：
browser_launch(project="demo", slot="a", headless=false,
               start_url="https://example.com/login")
browser_launch(project="demo", slot="b", headless=false,
               start_url="https://example.com/login")

browser_persist(slot="a")
browser_request(..., slot="a")
browser_request(..., slot="b")
```

| 概念 | 说明 |
|------|------|
| `project` | 项目命名空间；auth/profile 隔离的主键 |
| `slot` | `a` / `b` / … 同一项目内账号位 |
| `isolate_profile` | 默认 true |
| `auto_restore` / `auto_save` | 默认 true（新项目无文件则跳过 restore） |
| `start_url` | launch 后自动打开 |
| `channel` | 默认 `"chrome"` 用系统 Chrome；空串可用 bundled Chromium |

### Dual-account IDOR

1. launch a + b（带 start_url）  
2. 仅首次手动登录；之后靠 auto_restore  
3. 登录成功 → `browser_persist`（可选，close 也会 save）  
4. `browser_request(..., slot="a"|"b")` 交叉 orderId  

**绝不**为了换号 logout。

## Plan A — 真实浏览器附着（严格 bot 防护）

冷启动 / patchright 仍被 **managed challenge** 卡住时，不要反复 `browser_launch`，改走：

```
# step 1 — 起真实浏览器（独立暖 profile；推荐 Brave）
browser_open_real(project="demo", slot="a",
                  url="https://example.com/",
                  port=9222, browser="brave")   # "chrome" | "brave"

#   -> 在弹出窗口里人手过 challenge（暖 profile 复用后通常只需一次）

# step 2 — MCP 经 CDP 附着并抓包
browser_attach(project="demo", slot="a", port=9222)
```

要点：

| 项 | 说明 |
|----|------|
| 暖 profile | `real-chrome/<project>/<slot>[-brave]/`，跨 run 复用 clearance cookie |
| 与日常浏览器隔离 | 不用你正在用的 profile（已锁、无法开 CDP） |
| 捕获页 | attach 在**同一 context 新开页**（旧 tab 不发 Playwright 网络事件）；继承 context cookies |
| `browser_close` | attached slot **只断连**，不关真实窗口、不灌陈旧 auth |
| 等价写法 | `browser_launch(cdp_url="http://127.0.0.1:9222", project=…, slot=…)` |
| 多 slot port | slot `a` 默认 9222；`b` 默认 9223（未显式传 port 时） |
| `fresh=true` | 擦掉暖 profile（会丢掉已过的 challenge 状态） |

## Capture modes (尽量全量 = default)

| Mode | When |
|------|------|
| `capture_mode=all` | **Default.** HTTP(S) + WebSocket frames |
| `capture_mode=api` | Filter match only |

Session dir: `~/.grok/tools/chrome-hook-mcp/sessions/<project>_<slot>_<timestamp>_<id>/`

- `network.jsonl` · `bodies/` · `network.har`（close/export）
- `browser_network_dump` 结果在 `hits` 键（`count` = 总量）；body 默认上限 512KB

## Tool cheat sheet（27）

| Tool | Purpose |
|------|---------|
| `browser_set_project` | 切换 project 命名空间 |
| `browser_launch` | Start/attach slot；args: `slot`, `project`, `label`, `isolate_profile`, `headless`, `channel`, `proxy`, `cdp_url`, `start_url`, `auto_restore`, `auto_save`, … |
| `browser_open_real` | Plan A step1：起真实 Chrome/Brave + 调试端口 |
| `browser_attach` | Plan A step2：CDP 附着暖会话（`port` / `cdp_url`） |
| `browser_sessions` | List all slots + active |
| `browser_focus` | Set default active slot（可带 `project=`） |
| `browser_close` | Close one slot or `all_slots=true`；attached 只断连 |
| `browser_status` | Health（`all_slots=true` 等同 sessions） |
| `browser_navigate` / `click` / `type` / `press` / `wait` | Interact（`slot=`） |
| `browser_snapshot` / `screenshot` / `eval` | Observe |
| `browser_cookies_get` / `set` | Cookie jar per slot |
| `browser_persist` / `restore` | 立刻存/取 auth（project 作用域） |
| `browser_storage_save` / `load` | storage_state（双开优先于 load 切换） |
| `browser_network_dump` / `set_mode` / `set_filter` | Capture |
| `browser_export_har` | HAR 1.2 |
| `browser_request` | Authenticated API **per slot**（双账号 IDOR） |

多数工具 `slot=""` = 当前 active。

## Agent 操作约定

1. 先 `browser_set_project` 或 launch 时显式 `project=`
2. 双账号：同 project 下 a+b，用 `browser_request(slot=)` 交叉 ID
3. CF / managed challenge 失败 → **立刻切 Plan A**，勿反复冷 launch
4. 登录成功后 `browser_persist`；结束 `browser_close(persist=true)` 或 `all_slots=true`
5. 抓关键接口：`browser_network_dump` / `export_har`

## Safety

- Only **authorized** targets (bug bounty in-scope)
- Do not mass-create accounts or bypass KYC/captcha policies
- Auth tokens / profiles are account ownership — do not commit to public repos

## Install deps

```bash
pip install -r requirements.txt   # mcp, patchright, playwright
# 系统需安装 Google Chrome 和/或 Brave；channel / open_real 走本机二进制
# 若仅用 stock playwright fallback：
#   pip install playwright mcp && playwright install chromium
```
