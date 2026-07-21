#!/usr/bin/env python3
"""
chrome-hook-mcp — Multi-slot Chromium browser MCP for Grok CLI.

Supports parallel browsers (slot a / b / …) so dual-account testing does NOT
require logging out (server-side token revoke risk avoided).

Full-capture (default): HTTP(S) + WebSocket, jsonl, bodies, HAR.

Persistent dual-account sessions (PROJECT-SCOPED — required to avoid cross-site cookie pollution):
  - profiles/<project>/<slot>/     Chromium user-data
  - auth/<project>/<slot>.json     storage_state auto save/restore
  - auto_restore on launch, auto_save on close
  - project defaults: arg > CHROME_HOOK_PROJECT env > registry active_project > "default"

  [mcp_servers.chrome-hook]
  command = "python3"
  args = ["~/.grok/tools/chrome-hook-mcp/server.py"]  # or absolute path
  enabled = true
  startup_timeout_sec = 45
"""
from __future__ import annotations

import base64
import concurrent.futures
import functools
import json
import os
import platform
import queue
import re
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from mcp.server.fastmcp import FastMCP

# Prefer patchright: a drop-in Playwright with CDP-layer patches (Runtime.enable /
# console leak, command flags) that defeat Cloudflare Turnstile detection which
# plain JS stealth cannot. Falls back to stock playwright if unavailable.
DRIVER = "patchright"
try:
    from patchright.sync_api import sync_playwright, Browser, BrowserContext, Page
except ImportError:
    DRIVER = "playwright"
    try:
        from playwright.sync_api import sync_playwright, Browser, BrowserContext, Page
    except ImportError as e:
        raise SystemExit(
            "playwright or patchright required: pip install patchright"
        ) from e

mcp = FastMCP("chrome-hook")


# ---------------------------------------------------------------------------
# Playwright runs on one dedicated thread (Sync API + FastMCP asyncio)
# ---------------------------------------------------------------------------


class _PlaywrightThread:
    def __init__(self) -> None:
        self._q: queue.Queue = queue.Queue()
        self._t = threading.Thread(target=self._loop, name="chrome-hook-pw", daemon=True)
        self._t.start()

    def _loop(self) -> None:
        while True:
            item = self._q.get()
            if item is None:
                return
            fn, args, kwargs, fut = item
            try:
                fut.set_result(fn(*args, **kwargs))
            except BaseException as exc:  # noqa: BLE001
                fut.set_exception(exc)

    def submit(self, fn, *args, **kwargs):
        if threading.current_thread() is self._t:
            return fn(*args, **kwargs)
        fut: concurrent.futures.Future = concurrent.futures.Future()
        self._q.put((fn, args, kwargs, fut))
        return fut.result(timeout=300)


_PW = _PlaywrightThread()


def pw_thread(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return _PW.submit(fn, *args, **kwargs)

    return wrapper


IS_WINDOWS = os.name == "nt"


def _browser_candidates(kind: str = "chrome") -> list[str]:
    """Ordered candidate executable paths for a browser kind, per-OS. Covers
    macOS / Windows / Linux install locations plus PATH lookups. Brave is
    Chromium-based so CDP/Playwright work identically."""
    kind = (kind or "chrome").lower().strip()
    system = platform.system()  # 'Darwin' | 'Windows' | 'Linux'
    out: list[str] = []

    if system == "Darwin":
        if kind == "brave":
            out += [
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                "/Applications/Brave Browser Beta.app/Contents/MacOS/Brave Browser Beta",
            ]
        else:
            out += [
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                "/Applications/Google Chrome Beta.app/Contents/MacOS/Google Chrome Beta",
                "/Applications/Chromium.app/Contents/MacOS/Chromium",
            ]
    elif system == "Windows":
        bases = [
            os.environ.get("PROGRAMFILES", r"C:\Program Files"),
            os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
            os.environ.get("LOCALAPPDATA", ""),
        ]
        if kind == "brave":
            rel = ("BraveSoftware", "Brave-Browser", "Application", "brave.exe")
        else:
            rel = ("Google", "Chrome", "Application", "chrome.exe")
        for base in bases:
            if base:
                out.append(os.path.join(base, *rel))
    else:  # Linux / other unix
        if kind == "brave":
            out += [
                "/usr/bin/brave-browser",
                "/usr/bin/brave",
                "/opt/brave.com/brave/brave-browser",
                "/snap/bin/brave",
            ]
        else:
            out += [
                "/usr/bin/google-chrome",
                "/usr/bin/google-chrome-stable",
                "/usr/bin/chromium",
                "/usr/bin/chromium-browser",
                "/snap/bin/chromium",
            ]

    # PATH lookups (names differ per OS; shutil.which resolves .exe on Windows)
    if kind == "brave":
        names = ["brave-browser", "brave", "brave.exe"]
    else:
        names = [
            "google-chrome",
            "google-chrome-stable",
            "chrome",
            "chromium",
            "chromium-browser",
            "chrome.exe",
        ]
    for n in names:
        found = shutil.which(n)
        if found:
            out.append(found)
    return out


def _find_browser(kind: str = "chrome") -> Optional[str]:
    """Auto-locate the real browser binary for a kind ('chrome' | 'brave'),
    cross-platform. Returns the first existing candidate, or None."""
    for p in _browser_candidates(kind):
        try:
            if p and Path(p).exists():
                return p
        except Exception:
            continue
    return None


def _detect_chrome_major() -> str:
    """Best-effort installed Chrome/Chromium major version so the UA matches the
    real TLS/engine fingerprint (Cloudflare compares UA-claimed version against
    JA3/HTTP2; a stale UA is an instant bot flag). Cross-platform: reads the
    version-numbered dir next to the Windows binary, else runs `--version`
    (macOS/Linux). Falls back to a current version on any failure."""
    fallback = "150"
    binp = _find_browser("chrome") or _find_browser("brave")

    # Windows layout: ...\Application\<version>\ sits beside the .exe
    if binp:
        try:
            appdir = Path(binp).parent
            vers = [
                d.name
                for d in appdir.iterdir()
                if d.is_dir() and re.match(r"^\d+\.\d+\.\d+", d.name)
            ]
            if vers:
                vers.sort(key=lambda s: [int(x) for x in re.findall(r"\d+", s)[:4]])
                return vers[-1].split(".")[0]
        except Exception:
            pass

    for exe in ([binp] if binp else []) + ["google-chrome", "chromium"]:
        if not exe:
            continue
        try:
            out = subprocess.run(
                [exe, "--version"], capture_output=True, text=True, timeout=5
            ).stdout
            m = re.search(r"(\d+)\.\d+\.\d+", out)
            if m:
                return m.group(1)
        except Exception:
            continue
    return fallback


def _chrome_binary() -> Optional[str]:
    """Absolute path to the real Google Chrome/Chromium binary, or None."""
    return _find_browser("chrome")


def _browser_binary(kind: str = "chrome") -> Optional[str]:
    """Absolute path to the real browser binary for Plan A ('chrome' | 'brave')."""
    return _find_browser(kind)


def _ua_platform() -> str:
    """OS-appropriate UA platform token so the fallback UA matches the host."""
    system = platform.system()
    if system == "Windows":
        return "Windows NT 10.0; Win64; x64"
    if system == "Linux":
        return "X11; Linux x86_64"
    return "Macintosh; Intel Mac OS X 10_15_7"


CHROME_MAJOR = _detect_chrome_major()
UA = (
    f"Mozilla/5.0 ({_ua_platform()}) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    f"Chrome/{CHROME_MAJOR}.0.0.0 Safari/537.36"
)

# Optional outbound proxy for launched browsers (launch + open_real).
# No default — direct connection unless you opt in via:
#   - env CHROME_HOOK_PROXY=http://127.0.0.1:8080  (e.g. Burp)
#   - per-call proxy= on browser_launch / browser_open_real
# Pass proxy="none" (or CHROME_HOOK_PROXY=none) to force direct even if env is set.
DEFAULT_PROXY = (os.environ.get("CHROME_HOOK_PROXY") or "").strip()


def _resolve_proxy(proxy: str = "") -> Optional[str]:
    """Normalize proxy URL. Empty arg → env DEFAULT_PROXY (may also be empty = direct).
    'none'/'off'/'false' → no proxy."""
    raw = (proxy if proxy is not None else "").strip()
    if not raw:
        raw = DEFAULT_PROXY
    low = raw.lower()
    if low in ("", "none", "off", "false", "0", "direct", "no", "disabled"):
        return None
    if "://" not in raw:
        raw = f"http://{raw}"
    return raw


def _proxy_playwright_kw(proxy: str = "") -> dict[str, Any]:
    """Playwright launch/context proxy kw (or empty dict)."""
    server = _resolve_proxy(proxy)
    if not server:
        return {}
    return {"proxy": {"server": server}}

# Injected into every context before any page script runs. Removes the most
# common automation tells Cloudflare's challenge JS reads. Dependency-free
# equivalent of the essential bits of playwright-stealth / patchright.
STEALTH_JS = r"""
(() => {
  try {
    // navigator.webdriver -> undefined (top signal)
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
  } catch (e) {}
  try {
    // window.chrome present in real Chrome, absent under plain automation
    if (!window.chrome) window.chrome = {};
    if (!window.chrome.runtime) window.chrome.runtime = {};
  } catch (e) {}
  try {
    // Headless Chromium reports 0 plugins / mimeTypes
    Object.defineProperty(navigator, 'plugins', {
      get: () => [1, 2, 3, 4, 5],
    });
    Object.defineProperty(navigator, 'mimeTypes', {
      get: () => [1, 2, 3, 4],
    });
  } catch (e) {}
  try {
    Object.defineProperty(navigator, 'languages', {
      get: () => ['en-US', 'en'],
    });
  } catch (e) {}
  try {
    // Notification permission mismatch is a known headless tell
    const orig = navigator.permissions && navigator.permissions.query;
    if (orig) {
      navigator.permissions.query = (p) =>
        p && p.name === 'notifications'
          ? Promise.resolve({ state: Notification.permission })
          : orig(p);
    }
  } catch (e) {}
})();
"""
API_FILTER = re.compile(
    r"restapi|graphql|api/|auth|sso|login|token|order|pay|account|user|cookie|oauth|session",
    re.I,
)
ALL_FILTER = re.compile(r".*")
OUT_ROOT = Path.home() / ".grok" / "tools" / "chrome-hook-mcp" / "sessions"
# Dedicated persistent profiles for Plan A real-Chrome windows. Kept separate from
# your everyday Chrome profile (that one is locked while Chrome runs) and warmed
# over time so cf_clearance / challenge history persist across runs.
REAL_CHROME_ROOT = Path.home() / ".grok" / "tools" / "chrome-hook-mcp" / "real-chrome"
PROFILE_ROOT = Path.home() / ".grok" / "tools" / "chrome-hook-mcp" / "profiles"
AUTH_ROOT = Path.home() / ".grok" / "tools" / "chrome-hook-mcp" / "auth"
OUT_ROOT.mkdir(parents=True, exist_ok=True)
PROFILE_ROOT.mkdir(parents=True, exist_ok=True)
AUTH_ROOT.mkdir(parents=True, exist_ok=True)
TEXT_CT = ("json", "text", "javascript", "xml", "html", "x-www-form-urlencoded", "graphql")

# Window offsets so dual browsers don't fully stack
_SLOT_OFFSETS = {
    "a": (40, 40),
    "b": (520, 80),
    "c": (280, 160),
    "d": (80, 240),
}


@dataclass
class Session:
    slot: str = "a"
    project: str = "default"
    label: str = ""
    playwright: Any = None  # shared ref; owned by Registry
    browser: Optional[Browser] = None
    context: Optional[BrowserContext] = None
    page: Optional[Page] = None
    pages: list = field(default_factory=list)
    network: list[dict] = field(default_factory=list)
    har_entries: list[dict] = field(default_factory=list)
    pending_req: dict = field(default_factory=dict)
    network_filter: re.Pattern = field(default_factory=lambda: ALL_FILTER)
    capture_mode: str = "all"
    save_bodies: bool = True
    max_body_bytes: int = 512_000
    max_memory_events: int = 5000
    max_ws_payload: int = 64_000
    headless: bool = True
    user_data_dir: Optional[str] = None
    attached: bool = False  # connected over CDP to a real browser; never close it
    started_at: str = ""
    session_id: str = ""
    session_dir: Optional[Path] = None
    jsonl_path: Optional[Path] = None
    bodies_dir: Optional[Path] = None
    auto_save: bool = True
    auto_restore: bool = True
    auth_state_path: Optional[Path] = None
    last_persist_at: str = ""
    last_restore_from: str = ""
    _lock: Any = field(default_factory=threading.Lock)
    _hooked_pages: set = field(default_factory=set)


class Registry:
    """Project-scoped browser slots (project/slot) + shared Playwright driver."""

    def __init__(self) -> None:
        self.sessions: dict[str, Session] = {}
        # active key is always "project::slot"
        env_proj = (os.environ.get("CHROME_HOOK_PROJECT") or "default").strip()
        self.active_project: str = self.normalize_project(env_proj)
        self.active_slot: str = "a"
        self.playwright: Any = None
        self._lock = threading.Lock()

    @property
    def active(self) -> str:
        return self.session_key(self.active_project, self.active_slot)

    @active.setter
    def active(self, value: str) -> None:
        """Accept 'a', 'b', or 'project::slot'."""
        v = (value or "").strip()
        if "::" in v:
            proj, slot = v.split("::", 1)
            self.active_project = self.normalize_project(proj)
            self.active_slot = self.normalize_slot(slot, fallback="a")
        else:
            self.active_slot = self.normalize_slot(v, fallback="a")

    def normalize_project(self, project: Optional[str] = None) -> str:
        p = (project or "").strip().lower()
        if not p:
            p = (os.environ.get("CHROME_HOOK_PROJECT") or self.active_project or "default").strip().lower()
        p = re.sub(r"[^a-z0-9_-]", "", p) or "default"
        return p[:64]

    def normalize_slot(self, slot: Optional[str] = None, fallback: Optional[str] = None) -> str:
        s = (slot or "").strip().lower()
        if not s:
            s = fallback if fallback is not None else (self.active_slot or "a")
        s = re.sub(r"[^a-z0-9_-]", "", s) or "a"
        return s[:32]

    def session_key(self, project: Optional[str] = None, slot: Optional[str] = None) -> str:
        return f"{self.normalize_project(project)}::{self.normalize_slot(slot)}"

    def get(
        self,
        slot: Optional[str] = None,
        create: bool = True,
        project: Optional[str] = None,
    ) -> Session:
        proj = self.normalize_project(project if project is not None else self.active_project)
        name = self.normalize_slot(slot)
        key = self.session_key(proj, name)
        if key not in self.sessions:
            if not create:
                raise KeyError(key)
            self.sessions[key] = Session(slot=name, project=proj, label=name)
        return self.sessions[key]

    def ensure_playwright(self):
        if self.playwright is None:
            self.playwright = sync_playwright().start()
        return self.playwright

    def stop_playwright_if_idle(self) -> None:
        live = any(s.page is not None or s.context is not None for s in self.sessions.values())
        if live:
            return
        if self.playwright is not None:
            try:
                self.playwright.stop()
            except Exception:
                pass
            self.playwright = None


REG = Registry()


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _utc_har() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _slot_meta(sess: Session) -> dict:
    return {
        "project": sess.project or REG.active_project,
        "slot": sess.slot,
        "label": sess.label or sess.slot,
        "session_key": REG.session_key(sess.project, sess.slot),
    }


def _default_auth_path(slot: str, project: Optional[str] = None) -> Path:
    proj = REG.normalize_project(project if project is not None else REG.active_project)
    name = REG.normalize_slot(slot)
    d = AUTH_ROOT / proj
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{name}.json"


def _profile_dir(slot: str, project: Optional[str] = None) -> Path:
    proj = REG.normalize_project(project if project is not None else REG.active_project)
    name = REG.normalize_slot(slot)
    d = PROFILE_ROOT / proj / name
    d.mkdir(parents=True, exist_ok=True)
    return d


def _profile_auth_path(slot: str, project: Optional[str] = None) -> Path:
    return _profile_dir(slot, project) / "storage_state.json"


def _auth_candidates(slot: str, explicit: str = "", project: Optional[str] = None) -> list[Path]:
    """Ordered restore candidates for this project only (no cross-project leakage)."""
    proj = REG.normalize_project(project if project is not None else REG.active_project)
    name = REG.normalize_slot(slot)
    paths: list[Path] = []
    if explicit and explicit.strip():
        paths.append(Path(explicit.strip()).expanduser())
    paths.append(_default_auth_path(name, proj))
    paths.append(_profile_auth_path(name, proj))
    # de-dupe preserving order
    seen = set()
    out = []
    for p in paths:
        try:
            key = str(p.resolve()) if p.exists() else str(p)
        except Exception:
            key = str(p)
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def _pick_restore_path(slot: str, explicit: str = "", project: Optional[str] = None) -> Optional[Path]:
    existing = [
        p
        for p in _auth_candidates(slot, explicit, project=project)
        if p.exists() and p.stat().st_size > 10
    ]
    if not existing:
        return None
    existing.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return existing[0]


def _sanitize_cookies(cookies: list) -> list[dict]:
    out = []
    for c in cookies or []:
        if not isinstance(c, dict) or not c.get("name"):
            continue
        cc = {
            "name": c["name"],
            "value": c.get("value", ""),
            "domain": c.get("domain") or "",
            "path": c.get("path") or "/",
        }
        if c.get("expires") is not None:
            try:
                exp = float(c["expires"])
                if exp > 0:
                    cc["expires"] = exp
            except Exception:
                pass
        if "httpOnly" in c:
            cc["httpOnly"] = bool(c["httpOnly"])
        if "secure" in c:
            cc["secure"] = bool(c["secure"])
        ss = c.get("sameSite")
        if ss in ("Strict", "Lax", "None"):
            cc["sameSite"] = ss
        if cc["domain"] or c.get("url"):
            if not cc["domain"] and c.get("url"):
                cc["url"] = c["url"]
            out.append(cc)
    return out


def _persist_session(sess: Session, path: str = "") -> dict:
    """Save Playwright storage_state (cookies + localStorage) for a project/slot."""
    if sess.context is None or sess.page is None:
        return {"ok": False, "error": "not launched", "slot": sess.slot, "project": sess.project}
    targets: list[Path] = []
    if path and path.strip():
        targets.append(Path(path.strip()).expanduser())
    primary = _default_auth_path(sess.slot, sess.project)
    targets.append(primary)
    targets.append(_profile_auth_path(sess.slot, sess.project))
    if sess.session_dir:
        targets.append(sess.session_dir / "storage_state.json")
    # de-dupe
    seen = set()
    uniq: list[Path] = []
    for t in targets:
        k = str(t)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(t)
    written = []
    err = None
    try:
        # write primary via playwright then copy
        primary.parent.mkdir(parents=True, exist_ok=True)
        sess.context.storage_state(path=str(primary))
        written.append(str(primary))
        raw = primary.read_bytes()
        for t in uniq:
            if t.resolve() == primary.resolve():
                continue
            try:
                t.parent.mkdir(parents=True, exist_ok=True)
                t.write_bytes(raw)
                written.append(str(t))
            except Exception as e:
                err = str(e)
        sess.auth_state_path = primary
        sess.last_persist_at = _utc()
        _append_jsonl(
            sess,
            {
                "ts": _utc(),
                "dir": "meta",
                "event": "persist",
                "paths": written,
            },
        )
        return {
            "ok": True,
            "project": sess.project,
            "slot": sess.slot,
            "paths": written,
            "primary": str(primary),
            "persisted_at": sess.last_persist_at,
            "error": err,
        }
    except Exception as e:
        return {"ok": False, "project": sess.project, "slot": sess.slot, "error": str(e)}


def _apply_storage_state(sess: Session, state: dict, apply_local_storage: bool = True) -> dict:
    """Inject cookies (+ optional localStorage) into a live context."""
    if sess.context is None or sess.page is None:
        return {"ok": False, "error": "not launched"}
    cookies = _sanitize_cookies(state.get("cookies") or [])
    applied_cookies = 0
    if cookies:
        try:
            sess.context.add_cookies(cookies)
            applied_cookies = len(cookies)
        except Exception as e:
            return {"ok": False, "error": f"add_cookies: {e}", "cookies": 0}

    ls_origins = 0
    ls_keys = 0
    if apply_local_storage:
        for origin in state.get("origins") or []:
            origin_url = (origin or {}).get("origin") or ""
            items = (origin or {}).get("localStorage") or []
            if not origin_url or not items:
                continue
            try:
                sess.page.goto(origin_url, wait_until="domcontentloaded", timeout=25000)
                for it in items:
                    name = (it or {}).get("name")
                    value = (it or {}).get("value")
                    if name is None:
                        continue
                    sess.page.evaluate(
                        """([k, v]) => { try { localStorage.setItem(k, v); } catch (e) {} }""",
                        [name, value if value is not None else ""],
                    )
                    ls_keys += 1
                ls_origins += 1
            except Exception:
                continue
    return {
        "ok": True,
        "cookies": applied_cookies,
        "localStorage_origins": ls_origins,
        "localStorage_keys": ls_keys,
    }


def _restore_session(
    sess: Session, explicit: str = "", apply_local_storage: bool = True
) -> dict:
    path = _pick_restore_path(sess.slot, explicit, project=sess.project)
    if path is None:
        return {
            "ok": False,
            "restored": False,
            "reason": "no_storage_state_found",
            "project": sess.project,
            "slot": sess.slot,
            "looked_in": [str(p) for p in _auth_candidates(sess.slot, explicit, project=sess.project)],
        }
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        return {
            "ok": False,
            "restored": False,
            "error": f"read {path}: {e}",
            "project": sess.project,
            "slot": sess.slot,
        }
    result = _apply_storage_state(sess, state, apply_local_storage=apply_local_storage)
    result["restored"] = bool(result.get("ok"))
    result["from"] = str(path)
    result["project"] = sess.project
    result["slot"] = sess.slot
    if result.get("ok"):
        sess.last_restore_from = str(path)
        sess.auth_state_path = path
        _append_jsonl(
            sess,
            {
                "ts": _utc(),
                "dir": "meta",
                "event": "restore",
                "project": sess.project,
                "from": str(path),
                "cookies": result.get("cookies"),
            },
        )
    return result


def _ensure_page(sess: Session) -> Page:
    if sess.page is None:
        raise RuntimeError(
            f"Browser project='{sess.project}' slot='{sess.slot}' not launched. "
            f"Call browser_launch(project='{sess.project}', slot='{sess.slot}') first."
        )
    return sess.page


def _should_capture(sess: Session, url: str) -> bool:
    if sess.capture_mode == "all":
        return True
    return bool(sess.network_filter.search(url or ""))


def _append_jsonl(sess: Session, event: dict) -> None:
    if not sess.jsonl_path:
        return
    try:
        ev = dict(event)
        ev.setdefault("slot", sess.slot)
        with sess._lock:
            with open(sess.jsonl_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False, default=str) + "\n")
    except Exception:
        pass


def _push_memory(sess: Session, event: dict) -> None:
    with sess._lock:
        sess.network.append(event)
        if len(sess.network) > sess.max_memory_events:
            sess.network = sess.network[-sess.max_memory_events // 2 :]


def _safe_headers(headers: dict | None) -> list[dict]:
    out = []
    for k, v in (headers or {}).items():
        out.append({"name": k, "value": str(v)[:4000]})
    return out


def _read_body_preview(
    sess: Session, resp, save_prefix: str = ""
) -> tuple[str, str, Optional[str]]:
    preview = ""
    note = ""
    body_path = None
    try:
        headers = resp.headers or {}
        ct = headers.get("content-type", "")
        raw = resp.body()
        n = len(raw)
        if n > sess.max_body_bytes:
            raw = raw[: sess.max_body_bytes]
            note = f"truncated_to_{sess.max_body_bytes}_of_{n}"
        is_text = any(x in ct.lower() for x in TEXT_CT) or n < 4
        if is_text:
            try:
                text = raw.decode("utf-8", "replace")
            except Exception:
                text = raw.decode("latin-1", "replace")
            preview = text[:2000] if not sess.save_bodies else text[:500]
            if sess.save_bodies and sess.bodies_dir and n > 0:
                body_path = str(sess.bodies_dir / f"{save_prefix}.txt")
                Path(body_path).write_bytes(
                    raw if isinstance(raw, (bytes, bytearray)) else text.encode()
                )
                if sess.capture_mode == "all" or len(text) <= 8000:
                    preview = text[:8000]
        else:
            note = note or f"binary:{ct or 'unknown'}:{n}b"
            if sess.save_bodies and sess.bodies_dir and n > 0:
                body_path = str(sess.bodies_dir / f"{save_prefix}.bin")
                Path(body_path).write_bytes(raw)
            preview = f"[binary {n} bytes; {ct}]"
    except Exception as e:
        note = f"body_error:{e}"
    return preview, note, body_path


def _apply_stealth(sess: Session) -> None:
    """Inject anti-detection init script into the context. Must run before any
    page navigation so it patches the environment the challenge JS inspects.

    Skipped under patchright: it neutralizes these tells at the CDP layer more
    robustly, and a redundant init script would itself become a detectable tell."""
    if DRIVER == "patchright":
        return
    try:
        if sess.context is not None:
            sess.context.add_init_script(STEALTH_JS)
    except Exception:
        pass


def _attach_hooks(sess: Session, page: Page) -> None:
    pid = id(page)
    if pid in sess._hooked_pages:
        return
    sess._hooked_pages.add(pid)

    def on_request(req):
        try:
            if not _should_capture(sess, req.url):
                return
            rid = str(uuid.uuid4())
            post = ""
            try:
                post = req.post_data or ""
            except Exception:
                post = ""
            if post and len(post) > sess.max_body_bytes:
                post = post[: sess.max_body_bytes] + f"...[trunc]"
            post_file = None
            if sess.save_bodies and post and sess.bodies_dir:
                post_file = str(sess.bodies_dir / f"req_{rid[:8]}.txt")
                Path(post_file).write_text(post, encoding="utf-8", errors="replace")

            event = {
                "id": rid,
                "t": time.time(),
                "ts": _utc(),
                "dir": "req",
                "method": req.method,
                "url": req.url,
                "resource": req.resource_type,
                "headers": dict(req.headers),
                "postData": post[:8000]
                if not sess.save_bodies
                else (post[:2000] if post_file else post[:8000]),
                "postDataFile": post_file,
                "pageUrl": page.url,
                "slot": sess.slot,
            }
            try:
                sess.pending_req[id(req)] = {
                    "id": rid,
                    "started": time.time(),
                    "method": req.method,
                    "url": req.url,
                    "headers": dict(req.headers),
                    "postData": post,
                    "resource": req.resource_type,
                }
            except Exception:
                pass
            _push_memory(sess, event)
            _append_jsonl(sess, event)
        except Exception:
            pass

    def on_response(resp):
        try:
            if not _should_capture(sess, resp.url):
                return
            rid = str(uuid.uuid4())
            req_meta = sess.pending_req.pop(id(resp.request), None) if resp.request else None
            req_id = (req_meta or {}).get("id")
            started = (req_meta or {}).get("started") or time.time()
            elapsed_ms = int((time.time() - started) * 1000)

            preview, note, body_file = _read_body_preview(
                sess, resp, save_prefix=f"resp_{rid[:8]}"
            )
            try:
                req_headers = dict(resp.request.headers) if resp.request else {}
            except Exception:
                req_headers = (req_meta or {}).get("headers") or {}
            try:
                post_data = (req_meta or {}).get("postData") or ""
                if not post_data and resp.request:
                    post_data = resp.request.post_data or ""
            except Exception:
                post_data = (req_meta or {}).get("postData") or ""

            event = {
                "id": rid,
                "reqId": req_id,
                "t": time.time(),
                "ts": _utc(),
                "dir": "resp",
                "status": resp.status,
                "url": resp.url,
                "method": (req_meta or {}).get("method")
                or (resp.request.method if resp.request else ""),
                "resource": (req_meta or {}).get("resource") or "",
                "headers": dict(resp.headers),
                "requestHeaders": req_headers,
                "postData": (post_data or "")[:8000],
                "preview": preview,
                "bodyNote": note,
                "bodyFile": body_file,
                "timeMs": elapsed_ms,
                "pageUrl": page.url,
                "slot": sess.slot,
            }
            _push_memory(sess, event)
            _append_jsonl(sess, event)

            try:
                har_entry = {
                    "startedDateTime": _utc_har(),
                    "time": elapsed_ms,
                    "request": {
                        "method": event["method"] or "GET",
                        "url": resp.url,
                        "httpVersion": "HTTP/1.1",
                        "cookies": [],
                        "headers": _safe_headers(req_headers),
                        "queryString": [],
                        "headersSize": -1,
                        "bodySize": len((post_data or "").encode("utf-8", "replace")),
                        "postData": (
                            {
                                "mimeType": req_headers.get(
                                    "content-type", "application/json"
                                ),
                                "text": (post_data or "")[: sess.max_body_bytes],
                            }
                            if post_data
                            else None
                        ),
                    },
                    "response": {
                        "status": resp.status,
                        "statusText": "",
                        "httpVersion": "HTTP/1.1",
                        "cookies": [],
                        "headers": _safe_headers(dict(resp.headers)),
                        "content": {
                            "size": len(preview.encode("utf-8", "replace"))
                            if preview
                            else 0,
                            "mimeType": (resp.headers or {}).get("content-type", ""),
                            "text": preview
                            if preview and not preview.startswith("[binary")
                            else "",
                            "encoding": "",
                        },
                        "redirectURL": "",
                        "headersSize": -1,
                        "bodySize": -1,
                    },
                    "cache": {},
                    "timings": {"send": 0, "wait": elapsed_ms, "receive": 0},
                    "_id": rid,
                    "_reqId": req_id,
                    "_slot": sess.slot,
                }
                if har_entry["request"]["postData"] is None:
                    del har_entry["request"]["postData"]
                if body_file and body_file.endswith(".bin") and sess.save_bodies:
                    try:
                        raw = Path(body_file).read_bytes()[
                            : min(sess.max_body_bytes, 100_000)
                        ]
                        har_entry["response"]["content"]["text"] = base64.b64encode(
                            raw
                        ).decode("ascii")
                        har_entry["response"]["content"]["encoding"] = "base64"
                        har_entry["response"]["content"]["size"] = len(raw)
                    except Exception:
                        pass
                with sess._lock:
                    sess.har_entries.append(har_entry)
                    if len(sess.har_entries) > sess.max_memory_events:
                        sess.har_entries = sess.har_entries[
                            -sess.max_memory_events // 2 :
                        ]
            except Exception:
                pass
        except Exception:
            pass

    def on_requestfailed(req):
        try:
            if not _should_capture(sess, req.url):
                return
            event = {
                "id": str(uuid.uuid4()),
                "t": time.time(),
                "ts": _utc(),
                "dir": "fail",
                "method": req.method,
                "url": req.url,
                "failure": (req.failure or ""),
                "pageUrl": page.url,
                "slot": sess.slot,
            }
            sess.pending_req.pop(id(req), None)
            _push_memory(sess, event)
            _append_jsonl(sess, event)
        except Exception:
            pass

    def on_websocket(ws):
        try:
            ws_url = getattr(ws, "url", "") or ""
            if not _should_capture(sess, ws_url):
                return
            ws_id = str(uuid.uuid4())
            open_ev = {
                "id": ws_id,
                "t": time.time(),
                "ts": _utc(),
                "dir": "ws_open",
                "url": ws_url,
                "pageUrl": page.url,
                "slot": sess.slot,
            }
            _push_memory(sess, open_ev)
            _append_jsonl(sess, open_ev)

            def _frame_payload(payload) -> tuple[str, str, Optional[str]]:
                body_file = None
                if isinstance(payload, (bytes, bytearray)):
                    raw = bytes(payload)
                    n = len(raw)
                    if n > sess.max_ws_payload:
                        raw = raw[: sess.max_ws_payload]
                    try:
                        text = raw.decode("utf-8")
                        kind = "text"
                        preview = text[:8000]
                    except Exception:
                        kind = "binary"
                        preview = f"[binary {n}b]"
                        if sess.save_bodies and sess.bodies_dir:
                            body_file = str(
                                sess.bodies_dir
                                / f"ws_{ws_id[:8]}_{int(time.time()*1000)}.bin"
                            )
                            Path(body_file).write_bytes(raw)
                    else:
                        if sess.save_bodies and sess.bodies_dir and len(text) > 500:
                            body_file = str(
                                sess.bodies_dir
                                / f"ws_{ws_id[:8]}_{int(time.time()*1000)}.txt"
                            )
                            Path(body_file).write_text(
                                text, encoding="utf-8", errors="replace"
                            )
                    return preview, kind, body_file
                text = str(payload or "")
                if len(text) > sess.max_ws_payload:
                    text = text[: sess.max_ws_payload] + "...[trunc]"
                if sess.save_bodies and sess.bodies_dir and len(text) > 500:
                    body_file = str(
                        sess.bodies_dir / f"ws_{ws_id[:8]}_{int(time.time()*1000)}.txt"
                    )
                    Path(body_file).write_text(
                        text, encoding="utf-8", errors="replace"
                    )
                return text[:8000], "text", body_file

            def on_framesent(payload):
                try:
                    preview, kind, body_file = _frame_payload(payload)
                    ev = {
                        "id": str(uuid.uuid4()),
                        "wsId": ws_id,
                        "t": time.time(),
                        "ts": _utc(),
                        "dir": "ws_out",
                        "url": ws_url,
                        "kind": kind,
                        "preview": preview,
                        "bodyFile": body_file,
                        "pageUrl": page.url,
                        "slot": sess.slot,
                    }
                    _push_memory(sess, ev)
                    _append_jsonl(sess, ev)
                except Exception:
                    pass

            def on_framereceived(payload):
                try:
                    preview, kind, body_file = _frame_payload(payload)
                    ev = {
                        "id": str(uuid.uuid4()),
                        "wsId": ws_id,
                        "t": time.time(),
                        "ts": _utc(),
                        "dir": "ws_in",
                        "url": ws_url,
                        "kind": kind,
                        "preview": preview,
                        "bodyFile": body_file,
                        "pageUrl": page.url,
                        "slot": sess.slot,
                    }
                    _push_memory(sess, ev)
                    _append_jsonl(sess, ev)
                except Exception:
                    pass

            def on_close(_ws=None):
                try:
                    ev = {
                        "id": str(uuid.uuid4()),
                        "wsId": ws_id,
                        "t": time.time(),
                        "ts": _utc(),
                        "dir": "ws_close",
                        "url": ws_url,
                        "pageUrl": page.url,
                        "slot": sess.slot,
                    }
                    _push_memory(sess, ev)
                    _append_jsonl(sess, ev)
                except Exception:
                    pass

            ws.on("framesent", on_framesent)
            ws.on("framereceived", on_framereceived)
            ws.on("close", on_close)
        except Exception:
            pass

    page.on("request", on_request)
    page.on("response", on_response)
    page.on("requestfailed", on_requestfailed)
    page.on("websocket", on_websocket)


def _make_on_new_page(sess: Session):
    def _on_new_page(page: Page) -> None:
        try:
            page.set_default_timeout(30000)
            _attach_hooks(sess, page)
            sess.pages.append(page)
            sess.page = page
            _append_jsonl(
                sess, {"ts": _utc(), "dir": "meta", "event": "new_page", "url": page.url}
            )
        except Exception:
            pass

    return _on_new_page


def _init_session_dir(sess: Session) -> Path:
    sid = (
        f"{sess.project}_{sess.slot}_"
        + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "_"
        + uuid.uuid4().hex[:8]
    )
    d = OUT_ROOT / sid
    d.mkdir(parents=True, exist_ok=True)
    (d / "bodies").mkdir(exist_ok=True)
    sess.session_id = sid
    sess.session_dir = d
    sess.jsonl_path = d / "network.jsonl"
    sess.bodies_dir = d / "bodies"
    (d / "session.json").write_text(
        json.dumps(
            {
                "project": sess.project,
                "slot": sess.slot,
                "label": sess.label,
                "session_id": sid,
                "started_at": _utc(),
                "capture_mode": sess.capture_mode,
                "save_bodies": sess.save_bodies,
                "max_body_bytes": sess.max_body_bytes,
            },
            indent=2,
        )
    )
    _append_jsonl(
        sess,
        {
            "ts": _utc(),
            "dir": "meta",
            "event": "session_start",
            "session_id": sid,
            "project": sess.project,
            "slot": sess.slot,
        },
    )
    return d


def _cleanup_slot(sess: Session, stop_pw_if_idle: bool = True) -> None:
    if sess.attached:
        # Connected to a real user browser over CDP: only disconnect, never close
        # its context/pages/process. Closing here would kill the user's Chrome.
        try:
            if sess.browser:
                sess.browser.close()  # CDP disconnect; leaves the real browser running
        except Exception:
            pass
        sess.browser = None
        sess.context = None
        sess.page = None
        sess.pages.clear()
        sess._hooked_pages.clear()
        sess.pending_req.clear()
        sess.attached = False
        sess.playwright = None
        if stop_pw_if_idle:
            REG.stop_playwright_if_idle()
        return
    try:
        if sess.context:
            sess.context.close()
    except Exception:
        pass
    try:
        if sess.browser:
            sess.browser.close()
    except Exception:
        pass
    sess.browser = None
    sess.context = None
    sess.page = None
    sess.pages.clear()
    sess._hooked_pages.clear()
    sess.pending_req.clear()
    sess.playwright = None
    if stop_pw_if_idle:
        REG.stop_playwright_if_idle()


def _write_har(sess: Session, path: Path) -> Path:
    har = {
        "log": {
            "version": "1.2",
            "creator": {"name": "chrome-hook-mcp", "version": "3.0-multi"},
            "pages": [],
            "entries": list(sess.har_entries),
        }
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(har, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _status_dict(sess: Session) -> dict:
    jsonl_lines = 0
    if sess.jsonl_path and sess.jsonl_path.exists():
        try:
            with open(sess.jsonl_path, "rb") as f:
                jsonl_lines = sum(1 for _ in f)
        except Exception:
            pass
    auth_p = sess.auth_state_path or _default_auth_path(sess.slot, sess.project)
    return {
        "project": sess.project,
        "slot": sess.slot,
        "session_key": REG.session_key(sess.project, sess.slot),
        "label": sess.label or sess.slot,
        "launched": sess.page is not None,
        "url": sess.page.url if sess.page else None,
        "title": sess.page.title() if sess.page else None,
        "headless": sess.headless,
        "user_data_dir": sess.user_data_dir,
        "auto_save": sess.auto_save,
        "auto_restore": sess.auto_restore,
        "auth_state_path": str(auth_p),
        "auth_state_exists": Path(auth_p).exists(),
        "last_persist_at": sess.last_persist_at,
        "last_restore_from": sess.last_restore_from,
        "capture_mode": sess.capture_mode,
        "save_bodies": sess.save_bodies,
        "max_body_bytes": sess.max_body_bytes,
        "network_memory": len(sess.network),
        "har_entries": len(sess.har_entries),
        "jsonl_lines": jsonl_lines,
        "session_id": sess.session_id,
        "session_dir": str(sess.session_dir) if sess.session_dir else None,
        "network_jsonl": str(sess.jsonl_path) if sess.jsonl_path else None,
        "started_at": sess.started_at,
        "pages_hooked": len(sess._hooked_pages),
        "active": REG.active == REG.session_key(sess.project, sess.slot),
    }


# ---------------------------------------------------------------------------
# Tools — every tool takes optional slot= (empty → active slot)
# Auth/profile are PROJECT-SCOPED: never share auth across targets.
# ---------------------------------------------------------------------------


@mcp.tool()
@pw_thread
def browser_set_project(project: str = "default") -> str:
    """Set the active project namespace for auth/profile isolation.

    Auth lives under ~/.grok/tools/chrome-hook-mcp/auth/<project>/<slot>.json
    Profiles under .../profiles/<project>/<slot>/.

    Args:
        project: Short id e.g. 'demo', 'shop'. [a-z0-9_-]
    """
    proj = REG.normalize_project(project)
    REG.active_project = proj
    return json.dumps(
        {
            "ok": True,
            "active_project": REG.active_project,
            "active": REG.active,
            "auth_root": str(AUTH_ROOT / proj),
            "profile_root": str(PROFILE_ROOT / proj),
            "hint": "browser_launch(project=..., slot='a'|'b') — keep one project per target site",
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_sessions() -> str:
    """List all browser slots and which is active. Dual-account: expect slots a + b both launched."""
    items = []
    for _name, sess in sorted(REG.sessions.items()):
        items.append(_status_dict(sess))
    return json.dumps(
        {
            "ok": True,
            "active": REG.active,
            "active_project": REG.active_project,
            "active_slot": REG.active_slot,
            "count": len(items),
            "launched": sum(1 for x in items if x["launched"]),
            "sessions": items,
            "auth_layout": "auth/<project>/<slot>.json",
            "hint": "browser_launch(project='myproject', slot='a') then slot='b' for dual browsers",
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_focus(slot: str = "a", project: str = "") -> str:
    """Set the default active project/slot for subsequent tools that omit slot=.

    Args:
        slot: Slot name, e.g. 'a' or 'b'.
        project: Project id; empty keeps current active_project.
    """
    if project and project.strip():
        REG.active_project = REG.normalize_project(project)
    name = REG.normalize_slot(slot)
    REG.active_slot = name
    sess = REG.get(name, create=True, project=REG.active_project)
    return json.dumps(
        {
            "ok": True,
            "active": REG.active,
            "active_project": REG.active_project,
            "active_slot": REG.active_slot,
            "launched": sess.page is not None,
            "url": sess.page.url if sess.page else None,
        }
    )


@mcp.tool()
@pw_thread
def browser_launch(
    headless: bool = True,
    channel: str = "chrome",
    user_data_dir: str = "",
    network_filter: str = "",
    capture_mode: str = "all",
    save_bodies: bool = True,
    max_body_bytes: int = 512000,
    slot: str = "a",
    project: str = "",
    label: str = "",
    isolate_profile: bool = True,
    set_active: bool = True,
    auto_restore: bool = True,
    auto_save: bool = True,
    storage_state: str = "",
    start_url: str = "",
    cdp_url: str = "",
    locale: str = "",
    timezone_id: str = "",
    proxy: str = "",
) -> str:
    """Launch Chromium/Chrome in a project-scoped slot with persistent auth.

    ATTACH MODE (cdp_url set): instead of launching a fresh browser, connect over
    CDP to an already-running real Chrome you started with
    --remote-debugging-port. This is the ONLY reliable path for high-security
    High-security bot-protected sites: a freshly launched /
    cold-profile automated browser gets an unsolvable managed challenge even under
    patchright, while a real warm browser you passed CF in already holds
    cf_clearance. Same capture/multi-slot machinery applies to the attached tab.
    Prefer browser_open_real() to spawn that browser cross-platform, then
    browser_launch(cdp_url="http://127.0.0.1:9222", project=..., slot=...) (or the
    browser_attach() convenience wrapper).

    Dual-account: launch slot='a' then slot='b' under the SAME project — never logout A to switch.
    Auth path: ~/.grok/tools/chrome-hook-mcp/auth/<project>/<slot>.json
    Profile:  ~/.grok/tools/chrome-hook-mcp/profiles/<project>/<slot>/

    Args:
        headless: Run without UI (default True). Use False for captcha/login.
        channel: 'chrome' for system Google Chrome, or '' for bundled Chromium.
        user_data_dir: Optional persistent profile path. Overrides isolate_profile.
        network_filter: Regex when capture_mode=api.
        capture_mode: 'all' or 'api' (default all).
        save_bodies: Save bodies under session bodies/ (default True).
        max_body_bytes: Max body size per req/resp (default 512000).
        slot: Browser slot name — 'a', 'b', … (default 'a'). Independent cookies.
        project: Project id for auth/profile isolation (e.g. demo, shop).
            Empty → CHROME_HOOK_PROJECT env or current active_project.
        label: Optional human label (e.g. 'account_a').
        isolate_profile: If True and user_data_dir empty, use project profile dir.
        set_active: Make this slot the default for tools that omit slot= (default True).
        auto_restore: Load saved storage_state into this slot on launch (default True).
        auto_save: Persist storage_state on close / browser_persist (default True).
        storage_state: Optional explicit storage_state JSON path to restore.
        start_url: Optional URL to open after restore.
        proxy: Optional HTTP(S) proxy. Empty = env CHROME_HOOK_PROXY if set, else
            direct (no proxy). Pass "none" to force direct. Examples:
            "http://127.0.0.1:8080" (Burp), "http://127.0.0.1:7897" (Clash).
            Ignored in attach mode (cdp_url) — proxy is whatever the real browser uses.
    """
    proj = REG.normalize_project(project if project and project.strip() else REG.active_project)
    REG.active_project = proj
    name = REG.normalize_slot(slot)
    sess = REG.get(name, create=True, project=proj)
    sess.project = proj
    if label:
        sess.label = label
    elif not sess.label:
        sess.label = name

    if set_active:
        REG.active_project = proj
        REG.active_slot = name

    sess.auto_save = bool(auto_save)
    sess.auto_restore = bool(auto_restore)

    if sess.page is not None:
        return json.dumps(
            {
                "ok": True,
                "msg": "already launched",
                **_slot_meta(sess),
                "url": sess.page.url,
                "session_dir": str(sess.session_dir) if sess.session_dir else None,
                "capture_mode": sess.capture_mode,
                "auth_state_path": str(sess.auth_state_path)
                if sess.auth_state_path
                else str(_default_auth_path(name, proj)),
                "active": REG.active,
                "active_project": REG.active_project,
            }
        )

    mode = (capture_mode or "all").lower().strip()
    if mode not in ("all", "api"):
        mode = "all"
    sess.capture_mode = mode
    sess.save_bodies = bool(save_bodies)
    sess.max_body_bytes = int(max_body_bytes) if max_body_bytes > 0 else 512000

    if mode == "all":
        sess.network_filter = ALL_FILTER
    elif network_filter:
        sess.network_filter = re.compile(network_filter, re.I)
    else:
        sess.network_filter = API_FILTER

    profile = (user_data_dir or "").strip()
    if not profile and isolate_profile:
        profile = str(_profile_dir(name, proj))
        Path(profile).mkdir(parents=True, exist_ok=True)
        # Stale Chrome locks from crashed MCP kills often break persistent launch
        for lock_name in (
            "SingletonLock",
            "SingletonSocket",
            "SingletonCookie",
            "DevToolsActivePort",
        ):
            lp = Path(profile) / lock_name
            try:
                if lp.exists() or lp.is_symlink():
                    lp.unlink()
            except Exception:
                pass

    # Prefer seeding new_context with storage_state when not using persistent profile
    restore_path = (
        _pick_restore_path(name, storage_state, project=proj) if auto_restore else None
    )

    pw = REG.ensure_playwright()
    sess.playwright = pw
    sess.headless = headless
    sess.user_data_dir = profile or None
    sess.started_at = _utc()
    sess.network.clear()
    sess.har_entries.clear()
    sess.pending_req.clear()
    sess._hooked_pages.clear()
    sess.pages.clear()
    sess.auth_state_path = _default_auth_path(name, proj)

    session_dir = _init_session_dir(sess)

    ox, oy = _SLOT_OFFSETS.get(name, (40 + 40 * len(name), 40))
    args = [
        f"--window-position={ox},{oy}",
        f"--window-size=1100,800",
    ]
    # patchright manages automation flags internally; re-adding this flag is itself
    # a detectable inconsistency. Only stock playwright needs the manual override.
    if DRIVER != "patchright":
        args.insert(0, "--disable-blink-features=AutomationControlled")
    proxy_server = _resolve_proxy(proxy)
    proxy_kw = _proxy_playwright_kw(proxy)
    # Also set Chrome CLI proxy so channel=chrome / external binary paths honor it
    if proxy_server:
        args.append(f"--proxy-server={proxy_server}")
        # MITM proxies (Burp/ZAP) use a custom CA; without this HTTPS pages fail.
        args.append("--ignore-certificate-errors")
        args.append("--allow-insecure-localhost")
    # common is shared by launch() and launch_persistent_context; only put
    # launch-safe keys here. ignore_https_errors is context-only (added below).
    common = dict(headless=headless, args=args, **proxy_kw)
    ch = channel.strip() or None
    # Fingerprint kwargs. Under patchright + real Chrome the native UA/locale/
    # timezone are already self-consistent with the TLS/engine fingerprint and the
    # host IP; overriding them (e.g. forcing en-US on an Asia machine) creates the
    # exact timezone/locale mismatch Cloudflare flags. So default to NOT overriding
    # under patchright, and only apply what the caller explicitly passes. Stock
    # playwright has no native Chrome identity, so seed UA + en-US.
    fp_kw: dict[str, Any] = {}
    if DRIVER != "patchright":
        fp_kw["user_agent"] = UA
        fp_kw["locale"] = "en-US"
    if locale.strip():
        fp_kw["locale"] = locale.strip()
    if timezone_id.strip():
        fp_kw["timezone_id"] = timezone_id.strip()

    used_persistent = False
    attached = False
    attach_land_url = ""
    launch_fallback = None
    cdp = (cdp_url or "").strip()
    try:
        if cdp:
            # Attach to a real, already-warmed browser over CDP. Do NOT create a
            # fresh context, override UA, or inject stealth: it is a genuine browser.
            # Proxy is NOT applied here — use whatever the real browser was started with.
            sess.browser = pw.chromium.connect_over_cdp(cdp)
            ctxs = list(sess.browser.contexts)
            sess.context = ctxs[0] if ctxs else sess.browser.new_context()
            # A page that already existed in the CDP browser does NOT emit Playwright
            # network events (they aren't routed to a page Playwright didn't create),
            # so capture on it silently yields nothing. A fresh page in the SAME
            # context DOES emit events and inherits the context cookies (incl.
            # cf_clearance) — so it loads the site past Cloudflare without a new
            # challenge. Remember the existing tab's URL to land the capture page on.
            try:
                for _p in sess.context.pages:
                    if str(_p.url).startswith("http"):
                        attach_land_url = _p.url
                        break
            except Exception:
                pass
            sess.page = sess.context.new_page()
            attached = True
            used_persistent = True  # real profile; skip our storage_state restore
            sess.attached = True
            sess.user_data_dir = None
            proxy_server = None  # attach: proxy belongs to the real browser
        if not attached and profile:
            kwargs = dict(
                user_data_dir=profile,
                viewport={"width": 1280, "height": 900},
                **fp_kw,
                **common,
            )
            if proxy_server:
                kwargs["ignore_https_errors"] = True
            if ch:
                kwargs["channel"] = ch
            try:
                sess.context = pw.chromium.launch_persistent_context(**kwargs)
                sess.browser = None
                sess.page = (
                    sess.context.pages[0]
                    if sess.context.pages
                    else sess.context.new_page()
                )
                used_persistent = True
            except Exception as pe:
                # Profile lock / crash: fall back to ephemeral + storage_state
                launch_fallback = f"persistent_failed:{pe}"
                profile = ""
                sess.user_data_dir = None
        if not used_persistent:
            launch_kw = dict(common)
            if ch:
                launch_kw["channel"] = ch
            try:
                sess.browser = pw.chromium.launch(**launch_kw)
            except Exception:
                sess.browser = pw.chromium.launch(
                    headless=headless,
                    args=args,
                    **proxy_kw,
                )
            ctx_kw: dict[str, Any] = dict(
                viewport={"width": 1280, "height": 900},
                **fp_kw,
            )
            if proxy_server:
                ctx_kw["ignore_https_errors"] = True
            if restore_path is not None:
                ctx_kw["storage_state"] = str(restore_path)
            sess.context = sess.browser.new_context(**ctx_kw)
            sess.page = sess.context.new_page()
    except Exception as e:
        _cleanup_slot(sess)
        return json.dumps(
            {
                "ok": False,
                "error": str(e),
                "project": proj,
                "slot": name,
                "fallback": launch_fallback,
            }
        )

    sess.page.set_default_timeout(30000)
    if not attached:
        _apply_stealth(sess)
    # Hook our capture page (the fresh page in attach mode, the launched page
    # otherwise). Pre-existing CDP tabs are intentionally NOT hooked: they emit no
    # Playwright network events, so hooking them captures nothing and only adds noise.
    _attach_hooks(sess, sess.page)
    sess.pages.append(sess.page)
    try:
        sess.context.on("page", _make_on_new_page(sess))
    except Exception:
        pass

    restore_info: dict[str, Any] = {"restored": False}
    # Persistent profiles: inject backup cookies/localStorage on top of disk profile
    # Ephemeral: already seeded via storage_state; re-apply localStorage if needed
    # Attached real browser: never inject our stored auth — it is already logged in
    # and holds live cf_clearance; injecting stale cookies would break the session.
    if auto_restore and not attached:
        if used_persistent:
            restore_info = _restore_session(
                sess, explicit=storage_state, apply_local_storage=True
            )
        elif restore_path is not None:
            # cookies already in context; still apply localStorage via page
            restore_info = _restore_session(
                sess, explicit=str(restore_path), apply_local_storage=True
            )
            restore_info["via"] = restore_info.get("via") or "storage_state+inject"
        else:
            restore_info = _restore_session(sess, explicit=storage_state)
    if launch_fallback:
        restore_info["launch_fallback"] = launch_fallback

    # In attach mode the fresh capture page starts blank; land it on the tab you
    # passed Cloudflare in (or an explicit start_url). Same context => cf_clearance
    # travels with it, so no new challenge.
    land = (start_url or "").strip() or (attach_land_url if attached else "")
    if land:
        try:
            sess.page.goto(land, wait_until="domcontentloaded")
            sess.page.wait_for_timeout(1500)
        except Exception as e:
            restore_info["start_url_error"] = str(e)

    # If restore brought us to a site, persist back so profile + auth stay in sync
    if sess.auto_save and restore_info.get("restored"):
        try:
            _persist_session(sess)
        except Exception:
            pass

    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "headless": headless,
            "driver": DRIVER,
            "channel": ch or "chromium",
            "user_data_dir": sess.user_data_dir,
            "isolate_profile": bool(profile),
            "auto_restore": auto_restore,
            "auto_save": sess.auto_save,
            "auth_state_path": str(sess.auth_state_path),
            "restore": restore_info,
            "started_at": sess.started_at,
            "capture_mode": sess.capture_mode,
            "save_bodies": sess.save_bodies,
            "max_body_bytes": sess.max_body_bytes,
            "session_id": sess.session_id,
            "session_dir": str(session_dir),
            "network_jsonl": str(sess.jsonl_path),
            "url": sess.page.url if sess.page else None,
            "proxy": proxy_server,
            "active": REG.active,
            "active_project": REG.active_project,
            "note": "Auth/profile are project-scoped: auth/<project>/<slot>.json + profiles/<project>/<slot>/. Dual-account: same project, slots a+b, never logout to switch. Proxy is optional (off by default); set CHROME_HOOK_PROXY or proxy= to enable.",
        },
        ensure_ascii=False,
        default=str,
    )


@mcp.tool()
def browser_open_real(
    project: str = "",
    slot: str = "a",
    url: str = "",
    port: int = 9222,
    user_data_dir: str = "",
    fresh: bool = False,
    browser: str = "chrome",
    proxy: str = "",
) -> str:
    """Plan A · step 1 — spawn YOUR real browser with remote debugging so you can
    pass the challenge by hand, then attach with browser_attach(port=...).

    This is the only reliable route for high-security bot-protected sites where
    a freshly launched / cold automated browser
    gets an unsolvable challenge even under patchright. The window is a genuine
    browser — solve the challenge once and it stays warm (cf_clearance persists in a
    dedicated, reused profile), then the MCP attaches over CDP and captures traffic.

    Args:
        project: Project id (isolates the dedicated profile dir).
        slot: Slot name (a/b/…). Each slot gets its own port + profile.
        url: URL to open (the protected page). Optional.
        port: Remote debugging port. Default 9222 (slot 'b' -> 9223, etc. if unset).
        user_data_dir: Override profile dir. Default REAL_CHROME_ROOT/<project>/<slot>[-browser].
        fresh: If True, wipe the dedicated profile first (lose warmed cf_clearance).
        browser: 'chrome' (default) or 'brave'. Brave's anti-fingerprinting often
            clears managed challenges where a cold Chrome profile cannot. The profile is kept
            per-browser and REUSED across runs so its settings/clearance persist.
        proxy: Optional HTTP(S) proxy. Empty = env CHROME_HOOK_PROXY if set, else
            direct. Pass "none" to force direct.

    NOTE: uses a SEPARATE profile from your everyday browser (a running browser locks
    its own profile and cannot expose CDP on it). Your normal browser stays untouched.
    """
    proj = REG.normalize_project(project if project and project.strip() else REG.active_project)
    name = REG.normalize_slot(slot)
    kind = (browser or "chrome").lower().strip()
    if kind not in ("chrome", "brave"):
        kind = "chrome"
    binp = _browser_binary(kind)
    if not binp:
        return json.dumps({"ok": False, "error": f"{kind} browser binary not found"})

    # Distinct default port per slot so a+b can run side by side.
    if port == 9222 and name != "a":
        port = 9222 + (ord(name[0]) - ord("a")) % 20

    # Per-browser dedicated profile; chrome keeps the original path for back-compat.
    default_prof = REAL_CHROME_ROOT / proj / (name if kind == "chrome" else f"{name}-{kind}")
    prof = (user_data_dir or "").strip() or str(default_prof)
    if fresh:
        try:
            shutil.rmtree(prof, ignore_errors=True)
        except Exception:
            pass
    Path(prof).mkdir(parents=True, exist_ok=True)

    proxy_server = _resolve_proxy(proxy)
    args = [
        binp,
        f"--remote-debugging-port={int(port)}",
        f"--user-data-dir={prof}",
        "--no-first-run",
        "--no-default-browser-check",
        "--window-size=1100,800",
    ]
    if proxy_server:
        args.append(f"--proxy-server={proxy_server}")
        args.append("--ignore-certificate-errors")
        args.append("--allow-insecure-localhost")
    if url and url.strip():
        args.append(url.strip())
    # Detach so the browser outlives this call. POSIX uses a new session;
    # Windows uses DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP.
    popen_kw: dict[str, Any] = dict(
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    if IS_WINDOWS:
        popen_kw["creationflags"] = 0x00000008 | 0x00000200
    else:
        popen_kw["start_new_session"] = True
    try:
        proc = subprocess.Popen(args, **popen_kw)
    except Exception as e:
        return json.dumps({"ok": False, "error": f"spawn failed: {e}"})

    cdp_url = f"http://127.0.0.1:{int(port)}"
    return json.dumps(
        {
            "ok": True,
            "project": proj,
            "slot": name,
            "browser": kind,
            "binary": binp,
            "pid": proc.pid,
            "port": int(port),
            "cdp_url": cdp_url,
            "user_data_dir": prof,
            "url": url or None,
            "proxy": proxy_server,
            "next": f"Solve the challenge in the opened window, then call "
            f"browser_attach(project='{proj}', slot='{name}', port={int(port)}).",
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_attach(
    project: str = "",
    slot: str = "a",
    port: int = 9222,
    host: str = "127.0.0.1",
    cdp_url: str = "",
    capture_mode: str = "all",
    start_url: str = "",
) -> str:
    """Plan A · step 2 — attach the MCP to the real Chrome you passed the challenge in.

    Connects over CDP to the browser started by browser_open_real (or any Chrome
    launched with --remote-debugging-port) and takes over its live tab: full
    capture, multi-slot, request replay all work against the warm session. The real
    browser is never closed by browser_close (only disconnected) and its cookies are
    never overwritten with stale auth.

    Args:
        project: Project id (must match browser_open_real).
        slot: Slot name.
        port: Remote debugging port used in browser_open_real.
        host: Debug host (default 127.0.0.1).
        cdp_url: Full CDP URL; overrides host/port when set.
        capture_mode: 'all' (default) or 'api'.
        start_url: Optional URL to open in the attached browser after connecting.
    """
    endpoint = (cdp_url or "").strip() or f"http://{host}:{int(port)}"
    return browser_launch(
        project=project,
        slot=slot,
        cdp_url=endpoint,
        capture_mode=capture_mode,
        start_url=start_url,
        auto_restore=False,
    )


@mcp.tool()
@pw_thread
def browser_persist(slot: str = "", path: str = "") -> str:
    """Save cookies + localStorage for a slot (manual or called automatically on close).

    Args:
        slot: Slot name; empty = active.
        path: Optional extra path; always also writes auth/<project>/<slot>.json.
    """
    sess = REG.get(slot if slot else None)
    return json.dumps(_persist_session(sess, path=path), ensure_ascii=False)


@mcp.tool()
@pw_thread
def browser_restore(slot: str = "", path: str = "", start_url: str = "") -> str:
    """Restore cookies + localStorage into a live slot from disk backup.

    Args:
        slot: Slot name; empty = active.
        path: Optional storage_state JSON; default searches auth/<slot>.json etc.
        start_url: Optional URL to open after restore.
    """
    sess = REG.get(slot if slot else None)
    _ensure_page(sess)
    info = _restore_session(sess, explicit=path, apply_local_storage=True)
    if start_url and start_url.strip():
        try:
            sess.page.goto(start_url.strip(), wait_until="domcontentloaded")
            sess.page.wait_for_timeout(1000)
            info["url"] = sess.page.url
        except Exception as e:
            info["start_url_error"] = str(e)
    elif sess.page:
        info["url"] = sess.page.url
    if sess.auto_save and info.get("restored"):
        info["persist"] = _persist_session(sess)
    return json.dumps(info, ensure_ascii=False, default=str)


@mcp.tool()
@pw_thread
def browser_close(slot: str = "", all_slots: bool = False, persist: bool = True) -> str:
    """Close one slot (default active) or all slots. Auto-saves auth by default.

    Args:
        slot: Slot to close; empty = active slot.
        all_slots: If True, close every launched browser.
        persist: Save storage_state before close (default True if auto_save).
    """
    if all_slots:
        results = []
        for name in list(REG.sessions.keys()):
            results.append(
                json.loads(browser_close(slot=name, all_slots=False, persist=persist))
            )
        return json.dumps({"ok": True, "closed_all": True, "results": results})

    sess = REG.get(slot if slot else None, create=True)
    info = {
        **_slot_meta(sess),
        "session_dir": str(sess.session_dir) if sess.session_dir else None,
        "network_jsonl": str(sess.jsonl_path) if sess.jsonl_path else None,
        "events_memory": len(sess.network),
        "har_entries": len(sess.har_entries),
    }
    if persist and sess.auto_save and sess.page is not None:
        info["persist"] = _persist_session(sess)
    if sess.jsonl_path:
        _append_jsonl(sess, {"ts": _utc(), "dir": "meta", "event": "session_end"})
    if sess.har_entries and sess.session_dir:
        har_path = str(sess.session_dir / "network.har")
        try:
            _write_har(sess, Path(har_path))
            info["har"] = har_path
        except Exception as e:
            info["har_error"] = str(e)
    _cleanup_slot(sess)
    return json.dumps({"ok": True, "closed": True, **info})


@mcp.tool()
@pw_thread
def browser_navigate(url: str, wait_ms: int = 2000, slot: str = "") -> str:
    """Navigate current page to URL.

    Args:
        url: Absolute URL.
        wait_ms: Extra wait after load (milliseconds).
        slot: Browser slot (empty = active).
    """
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    page.goto(url, wait_until="domcontentloaded")
    if wait_ms > 0:
        page.wait_for_timeout(wait_ms)
    return json.dumps(
        {"ok": True, **_slot_meta(sess), "url": page.url, "title": page.title()}
    )


@mcp.tool()
@pw_thread
def browser_snapshot(max_text: int = 3000, slot: str = "") -> str:
    """Get page URL, title, visible text sample, and form inputs."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    inputs = page.eval_on_selector_all(
        "input, textarea, select, button",
        """els => els.slice(0, 80).map(e => ({
          tag: e.tagName.toLowerCase(),
          type: e.type || '',
          name: e.name || '',
          id: e.id || '',
          text: (e.innerText || e.value || e.placeholder || '').trim().slice(0, 80),
          visible: !!(e.offsetParent || e.getClientRects().length)
        })).filter(x => x.visible || x.type === 'hidden')""",
    )
    links = page.eval_on_selector_all(
        "a[href]",
        """els => els.slice(0, 40).map(e => ({
          text: (e.innerText||'').trim().slice(0,60),
          href: e.href
        })).filter(x => x.text || /login|sign|register|account|order|book/i.test(x.href))""",
    )
    try:
        text = page.inner_text("body")[:max_text]
    except Exception:
        text = ""
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "url": page.url,
            "title": page.title(),
            "inputs": inputs,
            "links": links[:30],
            "text": text,
            "capture_mode": sess.capture_mode,
            "network_events": len(sess.network),
            "session_dir": str(sess.session_dir) if sess.session_dir else None,
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_click(selector: str, timeout_ms: int = 10000, slot: str = "") -> str:
    """Click element by CSS or text selector (e.g. text=Sign In)."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    page.locator(selector).first.click(timeout=timeout_ms)
    page.wait_for_timeout(500)
    return json.dumps(
        {"ok": True, **_slot_meta(sess), "url": page.url, "title": page.title()}
    )


@mcp.tool()
@pw_thread
def browser_type(
    selector: str,
    text: str,
    clear: bool = True,
    submit: bool = False,
    slot: str = "",
) -> str:
    """Type into an input."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    loc = page.locator(selector).first
    if clear:
        loc.fill(text)
    else:
        loc.type(text)
    if submit:
        loc.press("Enter")
    return json.dumps({"ok": True, **_slot_meta(sess), "url": page.url})


@mcp.tool()
@pw_thread
def browser_press(key: str, slot: str = "") -> str:
    """Press a key (e.g. Enter, Escape, Tab)."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    page.keyboard.press(key)
    return json.dumps({"ok": True, **_slot_meta(sess), "key": key})


@mcp.tool()
@pw_thread
def browser_wait(ms: int = 1000, slot: str = "") -> str:
    """Wait for milliseconds."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    page.wait_for_timeout(ms)
    return json.dumps({"ok": True, **_slot_meta(sess), "waited_ms": ms})


@mcp.tool()
@pw_thread
def browser_screenshot(path: str = "", slot: str = "") -> str:
    """Take screenshot. Saves under session dir if path empty."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    if not path:
        base = sess.session_dir or OUT_ROOT
        path = str(base / f"shot_{sess.slot}_{int(time.time())}.png")
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(p), full_page=False)
    return json.dumps(
        {"ok": True, **_slot_meta(sess), "path": str(p), "url": page.url}
    )


@mcp.tool()
@pw_thread
def browser_eval(js: str, slot: str = "") -> str:
    """Evaluate JavaScript in the page."""
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    result = page.evaluate(js)
    try:
        return json.dumps(
            {"ok": True, **_slot_meta(sess), "result": result},
            ensure_ascii=False,
            default=str,
        )
    except Exception:
        return json.dumps(
            {"ok": True, **_slot_meta(sess), "result": str(result)}
        )


@mcp.tool()
@pw_thread
def browser_cookies_get(slot: str = "") -> str:
    """Get all cookies in the slot's browser context."""
    sess = REG.get(slot if slot else None)
    _ensure_page(sess)
    assert sess.context
    cookies = sess.context.cookies()
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "count": len(cookies),
            "cookies": cookies,
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_cookies_set(cookies_json: str, slot: str = "") -> str:
    """Set cookies from a JSON array (Playwright cookie format)."""
    sess = REG.get(slot if slot else None)
    _ensure_page(sess)
    assert sess.context
    cookies = json.loads(cookies_json)
    sess.context.add_cookies(cookies)
    return json.dumps({"ok": True, **_slot_meta(sess), "added": len(cookies)})


@mcp.tool()
@pw_thread
def browser_storage_save(path: str = "", slot: str = "") -> str:
    """Save storage state (cookies + localStorage) for a slot.

    Args:
        path: Optional extra path. Empty → auth/<slot>.json + profile backup.
        slot: Browser slot (empty = active).
    """
    sess = REG.get(slot if slot else None)
    _ensure_page(sess)
    return json.dumps(_persist_session(sess, path=path), ensure_ascii=False)


@mcp.tool()
@pw_thread
def browser_storage_load(path: str, slot: str = "") -> str:
    """Load storage state into the slot (non-persistent launch only).

    For dual-account prefer two slots (a/b) instead of load/switch.
    Persistent isolate_profile sessions should re-login in that profile.

    Args:
        path: Path from browser_storage_save.
        slot: Target slot.
    """
    sess = REG.get(slot if slot else None)
    if REG.playwright is None:
        return json.dumps({"ok": False, "error": "launch browser first", "slot": sess.slot})
    if sess.user_data_dir:
        return json.dumps(
            {
                "ok": False,
                "error": "storage_load not supported with isolate_profile/user_data_dir; "
                "use a separate slot for the other account instead.",
                "slot": sess.slot,
            }
        )
    try:
        if sess.context:
            sess.context.close()
    except Exception:
        pass
    if sess.browser is None:
        return json.dumps(
            {
                "ok": False,
                "error": "storage_load requires non-persistent launch (isolate_profile=false).",
                "slot": sess.slot,
            }
        )
    sess.context = sess.browser.new_context(
        storage_state=path,
        viewport={"width": 1280, "height": 900},
        **({} if DRIVER == "patchright" else {"user_agent": UA, "locale": "en-US"}),
    )
    sess.page = sess.context.new_page()
    sess.page.set_default_timeout(30000)
    sess._hooked_pages.clear()
    _apply_stealth(sess)
    _attach_hooks(sess, sess.page)
    try:
        sess.context.on("page", _make_on_new_page(sess))
    except Exception:
        pass
    sess.pages = [sess.page]
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "loaded": path,
            "url": sess.page.url,
        }
    )


@mcp.tool()
@pw_thread
def browser_network_dump(
    clear: bool = False,
    limit: int = 200,
    include_preview: bool = True,
    slot: str = "",
) -> str:
    """Return recent captured network events for a slot."""
    sess = REG.get(slot if slot else None)
    hits = sess.network[-limit:]
    if not include_preview:
        slim = []
        for h in hits:
            x = {
                k: v
                for k, v in h.items()
                if k not in ("preview", "postData", "headers", "requestHeaders")
            }
            slim.append(x)
        hits = slim
    if clear:
        with sess._lock:
            sess.network.clear()
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "count": len(hits),
            "total_memory": len(sess.network) if not clear else 0,
            "capture_mode": sess.capture_mode,
            "jsonl": str(sess.jsonl_path) if sess.jsonl_path else None,
            "session_dir": str(sess.session_dir) if sess.session_dir else None,
            "hits": hits,
        },
        ensure_ascii=False,
        default=str,
    )


@mcp.tool()
@pw_thread
def browser_network_set_filter(pattern: str, slot: str = "") -> str:
    """Set regex filter (only when capture_mode=api)."""
    sess = REG.get(slot if slot else None)
    sess.network_filter = re.compile(pattern, re.I)
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "pattern": pattern,
            "capture_mode": sess.capture_mode,
        }
    )


@mcp.tool()
@pw_thread
def browser_network_set_mode(
    capture_mode: str = "all",
    save_bodies: Optional[bool] = None,
    max_body_bytes: int = 0,
    slot: str = "",
) -> str:
    """Switch capture mode at runtime for a slot."""
    sess = REG.get(slot if slot else None)
    mode = (capture_mode or "all").lower().strip()
    if mode not in ("all", "api"):
        return json.dumps({"ok": False, "error": "capture_mode must be all|api"})
    sess.capture_mode = mode
    if mode == "all":
        sess.network_filter = ALL_FILTER
    else:
        sess.network_filter = API_FILTER
    if save_bodies is not None:
        sess.save_bodies = bool(save_bodies)
    if max_body_bytes and max_body_bytes > 0:
        sess.max_body_bytes = int(max_body_bytes)
    _append_jsonl(
        sess,
        {
            "ts": _utc(),
            "dir": "meta",
            "event": "set_mode",
            "capture_mode": sess.capture_mode,
            "save_bodies": sess.save_bodies,
            "max_body_bytes": sess.max_body_bytes,
        },
    )
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "capture_mode": sess.capture_mode,
            "save_bodies": sess.save_bodies,
            "max_body_bytes": sess.max_body_bytes,
        }
    )


@mcp.tool()
@pw_thread
def browser_export_har(path: str = "", slot: str = "") -> str:
    """Export captured traffic as HAR 1.2 JSON for a slot."""
    sess = REG.get(slot if slot else None)
    if not path:
        if not sess.session_dir:
            path = str(OUT_ROOT / f"network_{sess.slot}_{int(time.time())}.har")
        else:
            path = str(sess.session_dir / "network.har")
    p = _write_har(sess, Path(path))
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "path": str(p),
            "entries": len(sess.har_entries),
            "session_dir": str(sess.session_dir) if sess.session_dir else None,
            "jsonl": str(sess.jsonl_path) if sess.jsonl_path else None,
        }
    )


@mcp.tool()
@pw_thread
def browser_request(
    url: str,
    method: str = "GET",
    body: str = "",
    headers_json: str = "{}",
    slot: str = "",
) -> str:
    """HTTP request through a slot's cookie jar (ideal for dual-account IDOR).

    Args:
        url: Absolute URL.
        method: GET/POST/PUT/DELETE.
        body: Request body.
        headers_json: Extra headers JSON object.
        slot: Which account's cookies — 'a' or 'b'.
    """
    sess = REG.get(slot if slot else None)
    page = _ensure_page(sess)
    headers = json.loads(headers_json or "{}")
    method = method.upper()
    if method == "POST":
        if "content-type" not in {k.lower() for k in headers}:
            headers["Content-Type"] = "application/json"
        resp = page.request.post(url, data=body or "{}", headers=headers)
    elif method == "PUT":
        resp = page.request.put(url, data=body or "{}", headers=headers)
    elif method == "DELETE":
        resp = page.request.delete(url, headers=headers)
    else:
        resp = page.request.get(url, headers=headers)
    text = ""
    try:
        text = resp.text()[:8000]
    except Exception:
        pass
    return json.dumps(
        {
            "ok": True,
            **_slot_meta(sess),
            "status": resp.status,
            "url": resp.url,
            "headers": dict(resp.headers),
            "body": text,
        },
        ensure_ascii=False,
    )


@mcp.tool()
@pw_thread
def browser_status(slot: str = "", all_slots: bool = False) -> str:
    """Return browser/capture status for one slot or all.

    Args:
        slot: Slot name; empty = active.
        all_slots: If True, return every slot.
    """
    if all_slots:
        return browser_sessions()
    sess = REG.get(slot if slot else None, create=True)
    return json.dumps(
        {"ok": True, "active_default": REG.active, **_status_dict(sess)},
        ensure_ascii=False,
    )


if __name__ == "__main__":
    mcp.run(transport="stdio")
