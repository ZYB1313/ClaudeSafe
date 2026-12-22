# -*- coding: utf-8 -*-
"""配置管理：读写 config.json、解析代理地址、凭据脱敏。"""
from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, asdict
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit, urlunsplit

APP_DIR_NAME = "ClaudeGuard"

DEFAULT_CONFIG = {
    "entry_proxy": "",          # 本机入口代理（如 Clash），socks5:// 或 http://，可留空
    "exit_proxy": "",           # 静态出口代理 socks5://user:pass@host:port
    "proxy_port": 17890,        # 本地混合代理端口
    "control_port": 17891,      # mihomo 控制端口
    "timezone": "Asia/Tokyo",   # 伪装时区（浏览器时区对齐用）
    "lang": "en-US",
    "fail_closed": True,        # 出口异常时自动熔断（断网保护）
    "check_interval": 45,       # 出口自检间隔（秒）
    "allow_lan": False,
    "projects": [],             # 已接管的项目路径列表
    "desktop_mode": "isolated",  # isolated=隔离档案接管 / inplace=原档案注入代理
    "first_run_done": False,
}


def app_home() -> Path:
    """应用数据目录（配置、日志、隔离档案）。"""
    base = os.environ.get("CLAUDEGUARD_HOME") or str(Path.home() / "Library" / "Application Support")
    p = Path(base) / APP_DIR_NAME
    p.mkdir(parents=True, exist_ok=True)
    return p


def config_path() -> Path:
    return app_home() / "config.json"


def profiles_dir() -> Path:
    p = app_home() / "profiles"
    p.mkdir(parents=True, exist_ok=True)
    return p


def logs_dir() -> Path:
    p = app_home() / "logs"
    p.mkdir(parents=True, exist_ok=True)
    return p


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    p = config_path()
    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k in DEFAULT_CONFIG:
                    if k in data:
                        cfg[k] = data[k]
        except (OSError, ValueError):
            pass
    return cfg


def save_config(cfg: dict) -> None:
    """原子写入，避免半截配置。"""
    p = config_path()
    merged = dict(DEFAULT_CONFIG)
    merged.update({k: v for k, v in cfg.items() if k in DEFAULT_CONFIG})
    fd, tmp = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(merged, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, p)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


@dataclass
class ProxySpec:
    scheme: str      # socks5 / http
    host: str
    port: int
    username: str = ""
    password: str = ""

    @property
    def has_auth(self) -> bool:
        return bool(self.username)

    def masked(self) -> str:
        auth = f"{self.username}:***@" if self.username else ""
        return f"{self.scheme}://{auth}{self.host}:{self.port}"


_URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)


def parse_proxy_url(value: str, allow_http: bool = True) -> ProxySpec:
    """解析 socks5://、socks5h://、http:// 代理地址；校验严格，出错抛 ValueError。"""
    value = (value or "").strip()
    if not value:
        raise ValueError("代理地址为空")
    if any(c.isspace() for c in value):
        raise ValueError("代理地址不能包含空格或换行")
    if not _URL_RE.match(value):
        value = "socks5://" + value
    parts = urlsplit(value)
    scheme = parts.scheme.lower()
    if scheme == "socks5h":
        scheme = "socks5"
    allowed = {"socks5"} | ({"http"} if allow_http else set())
    if scheme not in allowed:
        raise ValueError("仅支持 socks5:// 或 http:// 代理地址")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("端口无效")
    if not parts.hostname or not port or not (1 <= port <= 65535):
        raise ValueError("必须包含有效的主机和端口(1-65535)")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("代理地址不能包含路径、查询参数或片段")
    if bool(parts.username) != bool(parts.password):
        raise ValueError("用户名和密码必须同时提供或同时省略")
    host = parts.hostname
    return ProxySpec(
        scheme=scheme,
        host=host,
        port=port,
        username=unquote(parts.username or ""),
        password=unquote(parts.password or ""),
    )


def normalize_proxy_url(value: str, allow_http: bool = True) -> str:
    spec = parse_proxy_url(value, allow_http=allow_http)
    cred = ""
    if spec.username:
        cred = f"{quote(spec.username, safe='')}:{quote(spec.password, safe='')}@"
    host = spec.host
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return urlunsplit((spec.scheme, f"{cred}{host}:{spec.port}", "", "", ""))
