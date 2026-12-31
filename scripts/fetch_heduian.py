#!/usr/bin/env python3
"""HEduian (合点) 机场节点抓取脚本.

对应服务: heduian.my (SSPanel 后端, 免流机场)
- 登录: POST /auth/login {email, passwd, remember_me}
- 节点: GET /getnodelist (需登录 cookie)
- 协议: 自动识别 VMess / VLESS / Trojan / Shadowsocks / Hysteria2 / AnyTLS / TUIC

节点格式说明 (raw_node.server 常见形态, 2026-12 实测):
  1. "host;port;aid;net;tls;;path=|host="          -> VMess/Trojan/VLESS (分号格式)
     中转: "...|relayserver=...|outside_port=..." -> 不能用 outside_port 直接判 AnyTLS
  2. "host;port=30832&up_mbps=...&obfs=salamander" -> Hysteria2
  3. "host;port=443|sni=...|insecure=1|outside_port=...|fp=chrome|
      min_idle_session=5|..."                      -> AnyTLS
  4. "host;port=443&congestion_control=bbr&...|sni=..." -> TUIC
  5. "s18.hdacd.com" (纯域名, method=aes-256-cfb) -> Shadowsocks

SSPanel 的 user 对象提供:
  uuid    -> VMess/VLESS 通用 id
  passwd  -> Shadowsocks 密码 (及 Hysteria2 混淆密码)
  method  -> Shadowsocks 加密方式

用法:
  HEDUIAN_EMAIL=xxx HEDUIAN_PASSWORD=xxx python3 scripts/fetch_heduian.py
  缺省凭据从环境变量读取; 未设置时退出并提示 (不硬编码凭据).

环境变量:
  HEDUIAN_BASE_URL   网站地址 (默认 https://www.heduian.my)
  HEDUIAN_EMAIL      登录邮箱
  HEDUIAN_PASSWORD   登录密码

输出: nodes/heduian_nodes.txt (base64 订阅, 与仓库其他脚本一致)
"""

from __future__ import annotations

import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fetch_node_common import save_subscription  # noqa: E402
from _repo_paths import NODES_DIR  # noqa: E402

SOURCE_NAME = "HEduian"
OUTPUT_FILE = NODES_DIR / "heduian_nodes.txt"
BASE_URL = os.getenv("HEDUIAN_BASE_URL", "https://www.heduian.my").rstrip("/")
EMAIL = os.getenv("HEDUIAN_EMAIL", "").strip()
PASSWORD = os.getenv("HEDUIAN_PASSWORD", "").strip()
TIMEOUT = int(os.getenv("HEDUIAN_TIMEOUT", "30"))

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"


def _request(
    session: urllib.request.OpenerDirector,
    path: str,
    method: str = "GET",
    data: dict[str, str] | None = None,
) -> str:
    headers = {
        "User-Agent": UA,
        "Referer": f"{BASE_URL}/auth/login",
        "Accept": "application/json, text/plain, */*",
    }
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(f"{BASE_URL}{path}", data=body, headers=headers, method=method)
    try:
        with session.open(request, timeout=TIMEOUT) as response:
            return response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:200]
        raise RuntimeError(f"HTTP {exc.code} on {path}: {detail}") from exc


def login(session: urllib.request.OpenerDirector) -> None:
    if not EMAIL or not PASSWORD:
        raise ValueError(
            "HEDUIAN_EMAIL / HEDUIAN_PASSWORD 未设置 (凭据不硬编码, 请用环境变量提供)"
        )
    body = _request(
        session,
        "/auth/login",
        method="POST",
        data={"email": EMAIL, "passwd": PASSWORD, "remember_me": "on"},
    )
    data = parse_json(body)
    if data.get("ret") != 1:
        raise RuntimeError(f"登录失败: {data.get('msg', body[:120])}")


def parse_json(text: str) -> dict[str, Any]:
    """解析响应开头的 JSON；SSPanel 站点偶尔在 JSON 后附带 PHP Warning。"""
    raw = (text or "").lstrip("\ufeff \t\r\n")
    try:
        data, _ = json.JSONDecoder().raw_decode(raw)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"非 JSON 响应: {raw[:120]}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"响应不是对象: {str(data)[:120]}")
    return data


def quote_tag(name: str) -> str:
    return urllib.parse.quote(str(name) or "Node")


_PROTOCOLS = ("vmess", "vless", "trojan", "anytls", "hysteria2", "tuic")
_NODE_TYPE_PROTOCOLS = {
    "2": "vmess", "3": "trojan", "4": "vless",
    "5": "hysteria2", "11": "vmess", "14": "trojan",
    "17": "vless", "18": "anytls",
}


def _numeric_port(value: Any) -> str:
    """Port values from SSPanel occasionally carry trailing commas/extra fields."""
    text = str(value or "").strip()
    for sep in (",", "|", "#", ";", " "):
        text = text.split(sep, 1)[0]
    return text.strip()


def _pipe_params(raw: str) -> dict[str, str]:
    """Parse the `|` / `;` options after the 5th semicolon of a V2Ray node."""
    parts = raw.split(";")
    if len(parts) <= 5:
        return {}
    params: dict[str, str] = {}
    for item in ";".join(parts[5:]).split("|"):
        item = item.strip().lstrip(";").strip()
        if "=" not in item:
            continue
        key, value = item.split("=", 1)
        key = key.strip()
        params[key] = value.strip()
        params[key.lower()] = value.strip()
    return params


def _raw_params(raw: str) -> dict[str, str]:
    """Parse `host;port=...&foo=...|bar=...` styles used by Hy2/TUIC/AnyTLS."""
    _, _, rest = raw.partition(";")
    params: dict[str, str] = {}
    for item in rest.replace("|", "&").split("&"):
        for piece in item.split(";"):
            if "=" not in piece:
                continue
            key, value = piece.split("=", 1)
            key = key.strip()
            params[key] = value.strip()
            params[key.lower()] = value.strip()
    return params


def _node_protocol(node: dict[str, Any], params: dict[str, str]) -> str:
    """Decide VMess/Trojan/VLESS for a semicolon-format node.

    `raw_node.type` is the legacy SSPanel protocol number on many sites
    (2=VMess, 3=Trojan, 4=VLESS); newer installs use 11/14/17. AnyTLS is
    detected from the server string, not from `type` (custom forks differ).
    """
    for key in ("protocol", "proto", "security_protocol"):
        value = str(node.get(key) or "").strip().lower()
        if value in _PROTOCOLS:
            return value
    for key in ("protocol", "proto"):
        value = str(params.get(key) or "").strip().lower()
        if value in _PROTOCOLS:
            return value
    type_value = str(node.get("type") or "").strip().lower()
    if type_value in _NODE_TYPE_PROTOCOLS:
        return _NODE_TYPE_PROTOCOLS[type_value]
    for key in ("method", "network", "obfs"):
        value = str(node.get(key) or "").strip().lower()
        if value in ("vmess", "vless", "trojan"):
            return value
    if params.get("flow") or params.get("pbk") or params.get("sid") or params.get("reality"):
        return "vless"
    if params.get("congestion_control") or params.get("udp_relay_mode") or params.get("zero_rtt_handshake"):
        return "tuic"
    return "vmess"


def _looks_tuic(raw: str) -> bool:
    low = raw.lower()
    return any(token in low for token in (
        "congestion_control=", "udp_relay_mode=", "zero_rtt_handshake=", "reduce_rtt=",
    ))


def _looks_anytls(raw: str) -> bool:
    low = raw.lower()
    if any(token in low for token in (
        "min_idle_session=", "idle_session_check_interval=", "idle_session_timeout=",
    )):
        return True
    # Pipe format + TLS fingerprint fields. A VMess relay also uses
    # outside_port, but it has semicolons and no sni/fp; never treat it as AnyTLS.
    return "|" in raw and "outside_port=" in low and "sni=" in low and "fp=" in low


def v2ray_link(node: dict[str, Any], user: dict[str, Any], protocol: str = "vmess") -> str:
    """Build VMess/Trojan/VLESS from SSPanel's `host;port;aid;net;tls;...` format.

    Handles relay parameters (`relayserver` + `outside_port`), TLS, WS/grpc
    transport, SNI, Reality (`pbk`/`sid`/`fp`) and `flow`.
    """
    raw = str(node.get("server", ""))
    parts = raw.split(";")
    if len(parts) < 4:
        return ""
    server = parts[0].strip()
    port = parts[1].strip()
    aid = parts[2].strip() or "0"
    net = parts[3].strip() or "tcp"
    tls_flag = parts[4].strip().lower() if len(parts) > 4 else ""
    params = _pipe_params(raw)
    net = str(params.get("network") or params.get("net") or net).strip() or "tcp"
    if net.lower() in ("", "none"):
        net = str(params.get("type") or "tcp").strip() or "tcp"
    host = str(params.get("host") or params.get("ws_host") or "").strip()
    path = str(params.get("path") or params.get("ws_path") or "").strip()
    service_name = str(
        params.get("serviceName") or params.get("servicename")
        or params.get("service_name") or ""
    ).strip()
    mode = str(params.get("mode") or "").strip()
    if net.lower() == "grpc" and service_name and not path:
        path = service_name
    final_server = str(
        params.get("relayserver") or params.get("relay_server")
        or params.get("relayServer") or server
    ).strip()
    final_port = _numeric_port(params.get("outside_port") or params.get("port") or port)
    security = str(params.get("security") or "").strip().lower()
    pbk = str(params.get("pbk") or params.get("publicKey") or "").strip()
    sid = str(params.get("sid") or params.get("shortId") or "").strip()
    reality = bool(
        pbk or sid or str(params.get("reality") or "").lower() in ("1", "true")
        or security == "reality"
    )
    tls_on = (
        tls_flag in ("tls", "xtls", "1", "true")
        or str(params.get("tls") or "").lower() in ("1", "true", "tls")
        or security in ("tls", "xtls", "reality")
        or reality
    )
    sni = str(
        params.get("sni") or params.get("serverName") or params.get("servername")
        or params.get("peer") or ""
    ).strip()
    tls_like = tls_on or protocol == "trojan" or reality
    if not sni and tls_like:
        sni = host or server
    fp = str(params.get("fp") or params.get("fingerprint") or "").strip()
    if reality and not fp:
        fp = "chrome"
    alpn = str(params.get("alpn") or "").strip()
    allow_insecure = str(
        params.get("allowInsecure") or params.get("allow_insecure")
        or params.get("insecure") or ""
    ).strip().lower() in ("1", "true")
    flow = str(params.get("flow") or "").strip()
    name = str(node.get("name") or "Node")
    if not final_server or not final_port:
        return ""

    if protocol == "vmess":
        uuid = str(user.get("uuid") or "").strip()
        if not uuid:
            return ""
        header_type = str(
            params.get("headerType") or params.get("header_type")
            or ("gun" if net.lower() == "grpc" else "none")
        ).strip() or "none"
        config = {
            "v": "2",
            "ps": name,
            "add": final_server,
            "port": final_port,
            "id": uuid,
            "aid": aid,
            "scy": "auto",
            "net": net,
            "type": header_type,
            "host": host,
            "path": path,
            "tls": "tls" if tls_on else "",
        }
        if tls_like:
            if sni:
                config["sni"] = sni
            if fp:
                config["fp"] = fp
            if alpn:
                config["alpn"] = alpn
        if allow_insecure:
            config["allowInsecure"] = True
        return "vmess://" + base64.b64encode(
            json.dumps(config, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")

    if protocol == "trojan":
        password = str(user.get("uuid") or user.get("passwd") or "").strip()
        if not password:
            return ""
        sec = "reality" if reality else "tls"
        query: list[tuple[str, str]] = [("security", sec)]
        if sni:
            query.append(("sni", sni))
        if net:
            query.append(("type", net))
        if host:
            query.append(("host", host))
        if path:
            query.append(("path", path))
        if service_name:
            query.append(("serviceName", service_name))
        if mode:
            query.append(("mode", mode))
        if pbk:
            query.append(("pbk", pbk))
        if sid:
            query.append(("sid", sid))
        if fp:
            query.append(("fp", fp))
        if alpn:
            query.append(("alpn", alpn))
        if allow_insecure:
            query.append(("allowInsecure", "1"))
        host_text = f"[{final_server}]" if ":" in final_server and not final_server.startswith("[") else final_server
        return (
            f"trojan://{urllib.parse.quote(password, safe='')}@{host_text}:{final_port}"
            f"?{urllib.parse.urlencode(query)}#{quote_tag(name)}"
        )

    if protocol == "vless":
        uuid = str(user.get("uuid") or "").strip()
        if not uuid:
            return ""
        sec = "reality" if reality else ("tls" if tls_on else "none")
        query = [("encryption", "none"), ("security", sec)]
        if sni:
            query.append(("sni", sni))
        if flow:
            query.append(("flow", flow))
        if net:
            query.append(("type", net))
        if host:
            query.append(("host", host))
        if path:
            query.append(("path", path))
        if service_name:
            query.append(("serviceName", service_name))
        if mode:
            query.append(("mode", mode))
        if pbk:
            query.append(("pbk", pbk))
        if sid:
            query.append(("sid", sid))
        if fp:
            query.append(("fp", fp))
        if alpn:
            query.append(("alpn", alpn))
        if allow_insecure:
            query.append(("allowInsecure", "1"))
        host_text = f"[{final_server}]" if ":" in final_server and not final_server.startswith("[") else final_server
        return (
            f"vless://{urllib.parse.quote(uuid, safe='')}@{host_text}:{final_port}"
            f"?{urllib.parse.urlencode(query)}#{quote_tag(name)}"
        )

    return ""


def vmess_link(node: dict[str, Any], uuid: str) -> str:
    """Backward-compatible VMess-only wrapper."""
    return v2ray_link(node, {"uuid": uuid}, "vmess")


def tuic_link(node: dict[str, Any], user: dict[str, Any]) -> str:
    """SSPanel TUIC: host;port=443&congestion_control=bbr&...|sni=..."""
    raw = str(node.get("server", ""))
    host, _, _ = raw.partition(";")
    host = host.strip()
    params = _raw_params(raw)
    port = _numeric_port(params.get("outside_port") or params.get("port") or "")
    uuid = str(user.get("uuid") or "").strip()
    password = str(user.get("passwd") or "").strip()
    if not (host and port and uuid and password):
        return ""
    query: list[tuple[str, str]] = [
        ("congestion_control", params.get("congestion_control") or "bbr"),
        ("udp_relay_mode", params.get("udp_relay_mode") or params.get("udp-relay-mode") or "native"),
        ("alpn", params.get("alpn") or "h3"),
        ("sni", params.get("sni") or params.get("host") or host),
    ]
    if str(params.get("zero_rtt_handshake") or params.get("reduce_rtt") or "").lower() in ("1", "true"):
        query.append(("reduce_rtt", "1"))
    if str(params.get("allow_insecure") or params.get("insecure") or params.get("allowinsecure") or "").lower() in ("1", "true"):
        query.append(("allow_insecure", "1"))
    if str(params.get("disable_sni") or "").lower() in ("1", "true"):
        query.append(("disable_sni", "1"))
    qs = urllib.parse.urlencode([(k, v) for k, v in query if v])
    host_text = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return (
        f"tuic://{urllib.parse.quote(uuid, safe='')}:{urllib.parse.quote(password, safe='')}"
        f"@{host_text}:{port}?{qs}#{quote_tag(node.get('name', ''))}"
    )


def hysteria2_link(node: dict[str, Any], user: dict[str, Any]) -> str:
    """port=...&obfs=salamander&obfs_password=...&allow_insecure=1 格式.

    SSPanel 免流实现: obfs_password 是节点级混淆密码(作 hy2 auth),
    用户 passwd 作 obfs-password 参数。
    """
    raw = str(node.get("server", ""))
    parts = raw.split(";")
    server = parts[0]
    params: dict[str, str] = {}
    if len(parts) > 1:
        for item in parts[1].split("&"):
            if "=" in item:
                key, value = item.split("=", 1)
                params[key] = value
    port_value = params.get("port", "")
    # SSPanel 的 Hy2 节点: port=外部端口#内部端口|host=SNI
    port = _numeric_port(port_value.split("#", 1)[0])
    extra = port_value.split("#", 1)[1] if "#" in port_value else ""
    host = ""
    for item in extra.split("|"):
        if "=" in item:
            key, value = item.split("=", 1)
            if key.strip().lower() in ("host", "sni", "servername"):
                host = value.strip()
    host = host or params.get("host") or params.get("sni") or params.get("serverName") or ""
    obfs = params.get("obfs", "")
    obfs_password = params.get("obfs_password", params.get("obfs-password", ""))
    if not (server and port):
        return ""
    auth = obfs_password or str(user.get("passwd", ""))
    query: dict[str, str] = {}
    if params.get("allow_insecure") in ("1", "true"):
        query["insecure"] = "1"
    if obfs:
        query["obfs"] = obfs
    if user.get("passwd"):
        query["obfs-password"] = str(user["passwd"])
    for key in ("upmbps", "downmbps"):
        if params.get(key):
            query[key] = params[key]
    if host:
        query["sni"] = host
    query_str = urllib.parse.urlencode({k: v for k, v in query.items() if v})
    suffix = f"?{query_str}" if query_str else ""
    return f"hysteria2://{urllib.parse.quote(auth, safe='')}@{server}:{port}{suffix}#{quote_tag(node.get('name', ''))}"


def shadowsocks_link(node: dict[str, Any], user: dict[str, Any]) -> str:
    """纯域名 plain 节点: SS (method + passwd)."""
    server = str(node.get("server", ""))
    method = str(node.get("method") or user.get("method") or "aes-256-gcm")
    password = str(user.get("passwd", ""))
    if not (server and password):
        return ""
    credentials = base64.urlsafe_b64encode(f"{method}:{password}".encode("utf-8")).decode("ascii").rstrip("=")
    return f"ss://{credentials}@{server}#{quote_tag(node.get('name', ''))}"


def anytls_link(node: dict[str, Any], user: dict[str, Any]) -> str:
    """SSPanel AnyTLS 节点（yiyo 等）：
    host;port=内部端口|sni=...|insecure=1|outside_port=对外端口|fp=chrome|udp=1|
    min_idle_session=5|idle_session_check_interval=30|idle_session_timeout=30

    密码用 user.uuid；extract_links 已优先把 nodes_muport[0].user 作为 user。
    """
    raw = str(node.get("server", ""))
    head, _, rest = raw.partition(";")
    host = head.strip()
    if not host:
        return ""
    params: dict[str, str] = {}
    for part in rest.split("|"):
        if "=" in part:
            key, value = part.split("=", 1)
            params[key.strip()] = value.strip()
    try:
        port = int(_numeric_port(params.get("outside_port") or params.get("port") or 443))
    except (TypeError, ValueError):
        return ""
    password = str(user.get("uuid") or user.get("passwd") or "").strip()
    if not password:
        return ""
    sni = params.get("sni") or host
    query: list[tuple[str, str]] = [
        ("security", "tls"),
        ("sni", sni),
        ("insecure", params.get("insecure", "1")),
        ("fp", params.get("fp", "chrome")),
    ]
    if params.get("udp"):
        query.append(("udp", params["udp"]))
    for key in ("min_idle_session", "idle_session_check_interval", "idle_session_timeout"):
        value = params.get(key)
        if value:
            if key != "min_idle_session" and value.isdigit():
                value += "s"
            query.append((key, value))
    host_text = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return (
        f"anytls://{urllib.parse.quote(password, safe='')}@{host_text}:{port}"
        f"?{urllib.parse.urlencode(query)}#{quote_tag(node.get('name', ''))}"
    )


def node_link(node: dict[str, Any], user: dict[str, Any]) -> str:
    raw = str(node.get("server", ""))
    if not raw:
        return ""
    raw_low = raw.lower()
    # 1) SSPanel 的 V2Ray 分号格式优先判断：host;port;aid;net;tls;...
    #    VMess 中转同样带 outside_port，必须在 AnyTLS 之前识别，否则会误判。
    if raw.count(";") >= 3:
        proto = _node_protocol(node, _pipe_params(raw))
        if proto in ("vmess", "vless", "trojan"):
            return v2ray_link(node, user, proto)
        if proto == "tuic":
            return tuic_link(node, user)
        if proto == "anytls":
            return anytls_link(node, user)
        if proto == "hysteria2":
            return hysteria2_link(node, user)
        return v2ray_link(node, user, "vmess")
    # 2) TUIC 的 congestion_control/udp_relay_mode 等特征
    if _looks_tuic(raw):
        return tuic_link(node, user)
    # 3) AnyTLS（min_idle_session 或 pipe + outside_port/sni/fp）
    if _looks_anytls(raw):
        return anytls_link(node, user)
    # 4) Hysteria2（port= + &/obfs= 参数）
    if "port=" in raw_low:
        return hysteria2_link(node, user)
    # 5) 纯域名 -> Shadowsocks
    return shadowsocks_link(node, user)


def extract_links(nodeinfo: dict[str, Any]) -> list[str]:
    user = nodeinfo.get("user") or {}
    if not isinstance(user, dict):
        user = {}
    # nodes_muport[0].user 提供真实 uuid/passwd (与 top-level user 相同, 双保险)
    muport = nodeinfo.get("nodes_muport")
    if isinstance(muport, list) and muport and isinstance(muport[0], dict):
        mu_user = muport[0].get("user") or {}
        if isinstance(mu_user, dict) and mu_user.get("uuid"):
            user = mu_user
    links: list[str] = []
    for node in nodeinfo.get("nodes", []):
        raw = node.get("raw_node") or node
        if not isinstance(raw, dict):
            continue
        link = node_link(raw, user)
        if link:
            links.append(link)
    return list(dict.fromkeys(links))


def main() -> int:
    # requests.Session 默认自动带 cookie; urllib 需显式挂 CookieProcessor,
    # 否则登录态丢失, getnodelist 返回 {"ret":-1}。
    session = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    try:
        login(session)
        print(f"[+] {SOURCE_NAME} 登录成功")
        body = _request(session, "/getnodelist")
        data = parse_json(body)
        if data.get("ret") != 1 or not isinstance(data.get("nodeinfo"), dict):
            raise RuntimeError(f"getnodelist 响应无效: {body[:150]}")
        links = extract_links(data["nodeinfo"])
    except Exception as exc:
        print(f"[-] {SOURCE_NAME} fetch failed: {exc}")
        return 1
    if not links:
        print(f"[-] {SOURCE_NAME} returned no supported proxy nodes")
        return 1
    save_subscription(OUTPUT_FILE, links)
    print(f"[+] saved {len(links)} {SOURCE_NAME} node(s): {OUTPUT_FILE.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
