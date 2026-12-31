#!/usr/bin/env python3
"""sing-box 节点验活公共逻辑（airport-mining 输出前过滤 dead 节点）。"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

TARGET = "https://api.ipify.org?format=json"
BASE_PORT = 21000


def parse_q(query: str) -> dict[str, str]:
    return {k: v[0] for k, v in urllib.parse.parse_qs(query, keep_blank_values=True).items()}


def _port(value, default: int = 443) -> int:
    text = str(value or "").strip()
    for sep in (",", "|", "#", ";"):
        text = text.split(sep, 1)[0]
    try:
        return int(text)
    except ValueError:
        return default


def vmess_outbound(link: str) -> dict:
    cfg = json.loads(base64.b64decode(link[8:]))
    net = (cfg.get("net") or "tcp").lower()
    ob = {
        "type": "vmess",
        "server": cfg["add"],
        "server_port": _port(cfg.get("port")),
        "uuid": cfg["id"],
        "alter_id": int(cfg.get("aid") or 0),
        "security": "auto",
    }
    if net == "ws":
        ob["transport"] = {
            "type": "ws",
            "path": cfg.get("path") or "/",
            "headers": {"Host": cfg.get("host") or ""},
        }
    if (cfg.get("tls") or "").lower() == "tls":
        ob["tls"] = {
            "enabled": True,
            "server_name": cfg.get("sni") or cfg.get("host") or cfg["add"],
            "insecure": bool(cfg.get("allowInsecure")),
        }
    return ob


def anytls_outbound(link: str) -> dict:
    u = urllib.parse.urlsplit(link)
    q = parse_q(u.query)
    ob = {
        "type": "anytls",
        "server": u.hostname,
        "server_port": u.port or 443,
        "password": urllib.parse.unquote(u.username or ""),
        "tls": {
            "enabled": True,
            "server_name": q.get("sni") or u.hostname,
            "insecure": q.get("insecure") == "1",
            "utls": {"enabled": True, "fingerprint": q.get("fp") or "chrome"},
        },
    }
    if q.get("min_idle_session"):
        ob["min_idle_session"] = int(q["min_idle_session"])
    if q.get("idle_session_check_interval"):
        ob["idle_session_check_interval"] = q["idle_session_check_interval"]
    if q.get("idle_session_timeout"):
        ob["idle_session_timeout"] = q["idle_session_timeout"]
    return ob


def hysteria2_parts(link: str) -> dict:
    body = link[len("hysteria2://"):]
    head, name = (body.rsplit("#", 1) if "#" in body else (body, ""))
    before_q, query = (head.split("?", 1) if "?" in head else (head, ""))
    authority, extra = (before_q.split("#", 1) if "#" in before_q else (before_q, ""))
    auth, hostport = (authority.rsplit("@", 1) if "@" in authority else ("", authority))
    if hostport.startswith("["):
        host, port = hostport.rsplit("]:", 1)
        host = host[1:]
    else:
        host, port = hostport.rsplit(":", 1)
    q = parse_q(query)
    extra_host = ""
    for item in extra.split("|"):
        if "=" in item:
            k, v = item.split("=", 1)
            if k.strip().lower() in ("host", "sni", "servername"):
                extra_host = v.strip()
    return {
        "server": host,
        "port": _port(port),
        "auth": urllib.parse.unquote(auth),
        "sni": q.get("sni") or extra_host or host,
        "query": q,
    }


def hysteria2_outbound(link: str) -> dict:
    p = hysteria2_parts(link)
    q = p["query"]
    ob = {
        "type": "hysteria2",
        "server": p["server"],
        "server_port": p["port"],
        "password": p["auth"],
        "tls": {
            "enabled": True,
            "server_name": p["sni"],
            "insecure": q.get("insecure") == "1",
        },
    }
    if q.get("obfs"):
        ob["obfs"] = {"type": q["obfs"], "password": q.get("obfs-password") or ""}
    return ob


def build_outbound(link: str) -> dict | None:
    proto = link.split("://", 1)[0]
    try:
        if proto == "vmess":
            return vmess_outbound(link)
        if proto == "anytls":
            return anytls_outbound(link)
        if proto == "hysteria2":
            return hysteria2_outbound(link)
    except Exception:  # noqa: BLE001
        return None
    return None


def verify_links(links: list[str], timeout: int = 20, workers: int = 10) -> list[str]:
    """Run one sing-box process; return only links whose exit request succeeds."""
    singbox = os.getenv("SINGBOX_BIN") or shutil.which("sing-box") or "sing-box"
    inbounds, outbounds, rules, items = [], [], [], []
    for i, link in enumerate(links):
        ob = build_outbound(link)
        if ob is None:
            continue
        ob["tag"] = f"out{i}"
        inbounds.append({
            "type": "http", "listen": "127.0.0.1",
            "listen_port": BASE_PORT + i, "tag": f"in{i}",
        })
        outbounds.append(ob)
        rules.append({"inbound": [f"in{i}"], "outbound": f"out{i}"})
        items.append((i, BASE_PORT + i, link))
    if not items:
        return []
    workdir = Path(os.environ.get("VERIFY_WORKDIR", "."))
    workdir.mkdir(parents=True, exist_ok=True)
    cfg_path = workdir / "verify_singbox.json"
    log_path = workdir / "verify_singbox.log"
    cfg_path.write_text(json.dumps({
        "log": {"level": "error"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "out0", "auto_detect_interface": True},
    }, ensure_ascii=False), encoding="utf-8")
    log = open(log_path, "w", encoding="utf-8")
    proc = subprocess.Popen([singbox, "run", "-c", str(cfg_path)], stdout=log, stderr=subprocess.STDOUT)
    time.sleep(5)
    if proc.poll() is not None:
        log.close()
        return []

    def probe(item):
        _, port, link = item
        proxy = f"http://127.0.0.1:{port}"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        )
        try:
            r = opener.open(TARGET, timeout=timeout)
            body = r.read().decode("utf-8", "replace")
            return link if r.status == 200 and json.loads(body).get("ip") else ""
        except Exception:  # noqa: BLE001
            return ""

    working: list[str] = []
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for fut in as_completed([pool.submit(probe, it) for it in items]):
                link = fut.result()
                if link:
                    working.append(link)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
    return working
