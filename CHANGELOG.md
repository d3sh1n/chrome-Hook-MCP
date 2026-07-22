# Changelog

## 0.2.0 — optional proxy & public hygiene

### Behavior

- **Proxy is optional** — default is **direct** (no proxy).
  - Opt in via env `CHROME_HOOK_PROXY` or per-call `proxy=` on `browser_launch` / `browser_open_real`.
  - Force direct with `proxy="none"` / `CHROME_HOOK_PROXY=none`.
- When a proxy **is** set, MITM-friendly TLS flags are applied automatically
  (`--ignore-certificate-errors`, Playwright `ignore_https_errors`) so intercepting
  proxies (e.g. Burp on `127.0.0.1:8080`) work without manual CA install in the
  automated profile.
- **Removed hard-coded legacy auth seed paths** — no project-family special cases
  that load dumps from fixed local paths. Auth is only `auth/<project>/<slot>.json`
  + profile storage_state.

### Isolation (unchanged, restated)

- Automation profiles live only under `~/.grok/tools/chrome-hook-mcp/`
  (`profiles/`, `real-chrome/`, `auth/`, `sessions/`).
- **Never** uses the daily browser user-data dir
  (`~/Library/Application Support/Google/Chrome` on macOS).
- `fresh=true` only wipes the dedicated Plan A profile under `real-chrome/`.

### Docs / public repo

- Examples use generic `project="demo"` and `https://example.com/` only.
- No engagement-specific hostnames or account identifiers in README / SKILL / server docstrings.
- Runtime state dirs are `.gitignore`d and must not be committed.

### Config sketch

```toml
[mcp_servers.chrome-hook]
command = "python3"
args = ["/ABS/PATH/TO/chrome-hook-mcp/server.py"]
enabled = true
startup_timeout_sec = 45
tool_timeout_sec = 180
# Optional:
# env = { CHROME_HOOK_PROXY = "http://127.0.0.1:8080" }
```
