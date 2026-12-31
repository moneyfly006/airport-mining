#!/usr/bin/env python3
"""SSPanel 机场批量扫描器 — 探测 + 自动注册 + 拉取节点（通用版）

方法论（不良林 getnodelist 教程 + 2026-08 实测扩展）：
  1. 探测：GET {domain}/getnodelist，未登录返回 {"ret":-1} 说明是 SSPanel vue 版
  2. 注册：POST /auth/register {email,name,passwd,repasswd,code:0}
     - 实测多数 SSPanel 机场无邮箱验证码、无邀请码（JS code 硬编码 0）
     - 优先 CF 无限邮箱（_cf_mail_register.py），域名被黑名单时自动降级
       随机 163/126/qq/outlook 邮箱（heduian 实测 icandoit.eu.org 被封）
  3. 登录：POST /auth/login {email,passwd}（保持 cookie）
  4. 拉节点：GET /getnodelist → nodeinfo.nodes[].raw_node.server 特征判断协议
     （VMess / VLESS / Trojan 分号格式、Hysteria2、AnyTLS、TUIC、Shadowsocks），
     用账号 uuid/passwd 拼接链接 —— 解析复用 scripts/fetch_heduian.py

机场清单来源（按优先级）：
  - 环境变量 SCAN_AIRPORTS：JSON 数组 [{"name":"x","base":"https://x.com"}, ...]
  - 环境变量 SCAN_AIRPORTS_FILE：指向 JSON 文件
  - 内置默认清单（已实测 SSPanel 机场）
    heduian.my 等。GitHub 机场推荐仓库（jctz123/jichang-tuijian、
    everett7623/airport-recommendations-2026、KaWaIDeSuNe/dijiajichang 等）
    多为付费/短链跳转，未列入默认；有新 SSPanel 机场可加进 SCAN_AIRPORTS。

环境变量：
  SCAN_AIRPORTS / SCAN_AIRPORTS_FILE  机场清单（见上）
  SCAN_ONLY_PROBE=1                   只探测不注册（列出 SSPanel vue 版候选）
  SCAN_TIMEOUT                        单请求超时（默认 20s）
  CF_API_TOKEN / CF_EMAIL_DOMAIN 等   见 _cf_mail_register.py（可选）

输出：
  nodes/scan_<slug>_nodes.txt   每个成功机场一个文件（base64 订阅）
  nodes/scan_<slug>.probe.json  探测结果（vue 版标记 / 注册状态 / 节点数）
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import string
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import fetch_heduian as heduian  # noqa: E402  复用 SSPanel 解析
from _fetch_node_common import save_subscription  # noqa: E402
from _repo_paths import NODES_DIR  # noqa: E402

try:
    from _cf_mail_register import CfMailRegister  # noqa: E402
except ImportError:  # pragma: no cover
    CfMailRegister = None

try:
    from _gmail_register import GmailAliasRegister  # noqa: E402
except ImportError:  # pragma: no cover
    GmailAliasRegister = None

try:
    from _mail126_register import Mail126Register  # noqa: E402
except ImportError:  # pragma: no cover
    Mail126Register = None

# CF / Gmail / 126 邮箱注册器单例：只初始化一次（无凭据时初始化失败，之后直接跳过）
_cf_register = None
_gmail_register = None
_mail126_register = None


def _get_cf_register():
    global _cf_register
    if _cf_register is None and CfMailRegister is not None:
        try:
            _cf_register = CfMailRegister()
        except Exception:  # noqa: BLE001
            _cf_register = False
    return _cf_register if _cf_register else None


def _get_gmail_register():
    global _gmail_register
    if _gmail_register is None and GmailAliasRegister is not None:
        try:
            _gmail_register = GmailAliasRegister()
        except Exception:  # noqa: BLE001
            _gmail_register = False
    return _gmail_register if _gmail_register else None


def _get_126_register():
    global _mail126_register
    if _mail126_register is None and Mail126Register is not None:
        try:
            _mail126_register = Mail126Register()
        except Exception:  # noqa: BLE001
            _mail126_register = False
    return _mail126_register if _mail126_register else None

SOURCE_NAME = "SSPanelScan"
TIMEOUT = int(os.getenv("SCAN_TIMEOUT", "20"))
ONLY_PROBE = os.getenv("SCAN_ONLY_PROBE", "") == "1"
# 邮箱验证码等待时间；collect_airports 的单机场超时也要大于它
EMAIL_CODE_TIMEOUT = int(os.getenv("SCAN_EMAIL_CODE_TIMEOUT", "60"))
SEND_PATHS = ("/auth/send", "/auth/email/verify/1", "/auth/email/verify/2")

# 实测可注册的邮箱域（heduian 等 SSPanel 机场；icandoit.eu.org 被部分机场黑名单）
FALLBACK_DOMAINS = ("163.com", "126.com", "qq.com", "outlook.com")

DEFAULT_AIRPORTS = [
    {"name": "heduian", "base": "https://www.heduian.my"},
]


def _slug(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", name).strip("_").lower()
    return slug or "airport"


def load_airports() -> list[dict]:
    airports: list[dict] = []
    raw = os.getenv("SCAN_AIRPORTS", "").strip()
    path = os.getenv("SCAN_AIRPORTS_FILE", "").strip()
    if raw:
        try:
            airports = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"SCAN_AIRPORTS 不是合法 JSON: {exc}") from exc
    elif path:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        lines = [l for l in text.splitlines() if not l.strip().startswith("//")]
        airports = json.loads("\n".join(lines))
    else:
        airports = list(DEFAULT_AIRPORTS)

    normalized = []
    for item in airports:
        if not isinstance(item, dict):
            continue
        base = str(item.get("base") or item.get("url") or "").strip().rstrip("/")
        name = str(item.get("name") or base).strip()
        if not base:
            continue
        if not base.startswith("http"):
            base = f"https://{base}"
        normalized.append({
            "name": name,
            "base": base,
            "invite_code": str(item.get("invite_code") or "").strip(),
        })
    return normalized


def _session() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor())


def _request(
    session: urllib.request.OpenerDirector,
    base: str,
    path: str,
    method: str = "GET",
    data: dict[str, str] | None = None,
    referer: str | None = None,
) -> tuple[int, str]:
    headers = {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36",
        "Referer": referer or f"{base}{path}",
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    }
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        headers["X-Requested-With"] = "XMLHttpRequest"
        headers["Origin"] = base
    request = urllib.request.Request(
        f"{base}{path}", data=body, headers=headers, method=method
    )
    try:
        with session.open(request, timeout=TIMEOUT) as response:
            return response.status, response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:200]
        return exc.code, detail
    except Exception as exc:  # 网络错误（超时/DNS）不致命
        return 0, f"network error: {exc}"


def probe(session: urllib.request.OpenerDirector, base: str) -> tuple[bool, str]:
    """未登录访问 /getnodelist；{"ret":-1} 或 {"ret":0} = SSPanel vue 版。"""
    status, body = _request(session, base, "/getnodelist")
    if status != 200:
        return False, f"HTTP {status}"
    text = body.strip()
    if text.startswith("{") and '"ret"' in text:
        return True, text[:120]
    return False, text[:120]


def _random_email() -> str:
    local = "hd" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(12))
    return f"{local}@{secrets.choice(FALLBACK_DOMAINS)}"


def _random_password() -> str:
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(12)) + "Aa1!"


def _persistent_password(domain: str, provider: str) -> str:
    """Stable per-site/provider password derived from ACCOUNT_SALT.

    A site account registered with <provider> can then be reused on the next
    run without storing any password in the public repository.
    """
    salt = os.getenv("ACCOUNT_SALT", "").strip()
    if not salt:
        return _random_password()
    digest = hmac.new(
        salt.encode("utf-8"), f"{provider}:{domain.lower()}".encode("utf-8"), hashlib.sha256
    ).hexdigest()[:20]
    return f"Pw!{digest}"


def _provider_email(provider, domain: str, style: str = "") -> str:
    base = _account_key(domain)
    if hasattr(provider, "email_for_domain"):
        try:
            return provider.email_for_domain(base, style) if style else provider.email_for_domain(base)
        except TypeError:
            return provider.email_for_domain(base)
    return provider.new_email(style=style) if style else provider.new_email()


def _mask_email(email: str) -> str:
    try:
        local, domain = str(email).split("@", 1)
        return (local[:2] + "***@" + domain) if local else "***@" + domain
    except ValueError:
        return "***"


def _json_from_body(body: str) -> dict:
    """解析响应开头的 JSON；SSPanel 偶尔在 JSON 后附带 PHP Warning。"""
    text = (body or "").lstrip("\ufeff \t\r\n")
    if not text.startswith("{"):
        raise ValueError("响应不是 JSON")
    data, _ = json.JSONDecoder().raw_decode(text)
    if not isinstance(data, dict):
        raise ValueError("响应不是 JSON 对象")
    return data


_KNOWN_ACCOUNTS_CACHE: dict[str, dict] | None = None


def _account_key(value: str) -> str:
    text = str(value or "").strip().lower()
    if text.startswith("http"):
        text = urllib.parse.urlsplit(text).netloc
    text = text.split("/")[0]
    if text.startswith("www."):
        text = text[4:]
    return text


def _load_known_accounts() -> dict[str, dict]:
    """SCAN_ACCOUNTS：已有账号 JSON（secret），避免对验证码/人机验证站点硬注册。

    支持两种结构：
      {"yiyo.io": {"email": "...", "password": "..."}}
      [{"domain": "yiyo.io", "email": "...", "password": "..."}]
    """
    global _KNOWN_ACCOUNTS_CACHE
    if _KNOWN_ACCOUNTS_CACHE is not None:
        return _KNOWN_ACCOUNTS_CACHE
    raw = os.getenv("SCAN_ACCOUNTS", "").strip()
    accounts: dict[str, dict] = {}
    if raw:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            print("[!] SCAN_ACCOUNTS 不是合法 JSON，忽略已有账号")
            data = {}
        items: list[tuple[str, dict]] = []
        if isinstance(data, dict):
            items = [(k, v) for k, v in data.items() if isinstance(v, dict)]
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, dict):
                    items.append((item.get("domain") or item.get("host") or item.get("base") or "", item))
        for domain, cred in items:
            email = str(cred.get("email") or cred.get("username") or "").strip()
            password = str(cred.get("password") or cred.get("passwd") or "").strip()
            key = _account_key(domain)
            if key and email and password:
                accounts[key] = {"email": email, "password": password}
    _KNOWN_ACCOUNTS_CACHE = accounts
    return accounts


def _known_account(base: str) -> dict | None:
    accounts = _load_known_accounts()
    if not accounts:
        return None
    key = _account_key(base)
    if key in accounts:
        return accounts[key]
    host = urllib.parse.urlsplit(base).hostname or ""
    if host.startswith("www."):
        host = host[4:]
    return accounts.get(host)


def register(
    session: urllib.request.OpenerDirector, base: str, email: str, password: str,
    emailcode: str = "", code: str = "0",
) -> bool:
    payload = {
        "email": email,
        "name": email.split("@")[0],
        "passwd": password,
        "repasswd": password,
        "code": str(code or "0"),
    }
    # 不需要邮箱验证码的站点不要带空 emailcode，避免个别后端把它当“必填但为空”
    if emailcode:
        payload["emailcode"] = emailcode
    status, body = _request(
        session, base, "/auth/register", method="POST", data=payload,
        referer=f"{base}/auth/register",
    )
    if status != 200:
        return False
    try:
        data = _json_from_body(body)
    except Exception:  # noqa: BLE001
        return False
    return data.get("ret") == 1


def login(
    session: urllib.request.OpenerDirector, base: str, email: str, password: str
) -> bool:
    status, body = _request(
        session,
        base,
        "/auth/login",
        method="POST",
        data={"email": email, "passwd": password, "code": "", "remember_me": "on"},
        referer=f"{base}/auth/login",
    )
    if status != 200:
        return False
    try:
        data = _json_from_body(body)
    except Exception:  # noqa: BLE001
        return False
    return data.get("ret") == 1


def send_email_code(
    session: urllib.request.OpenerDirector, base: str, email: str
) -> tuple[bool, str]:
    """发送邮箱验证码，兼容 SSPanel 常见的三种路由。

    - /auth/send                     普通 SSPanel（bgpnet / easier / linbei）
    - /auth/email/verify/1|2         部分定制版（huojian 系列）
    """
    notes: list[str] = []
    for path in SEND_PATHS:
        status, body = _request(
            session, base, path, method="POST", data={"email": email},
            referer=f"{base}/auth/register",
        )
        if status != 200:
            notes.append(f"{path}: HTTP {status}")
            continue
        try:
            data = _json_from_body(body)
        except Exception:  # noqa: BLE001
            notes.append(f"{path}: 非 JSON")
            continue
        if data.get("ret") == 1:
            return True, f"{path}: {data.get('msg', 'ok')}"
        notes.append(f"{path}: {data.get('msg', 'ret=' + str(data.get('ret')))}")
    return False, "; ".join(notes)


def _site_brand(session: urllib.request.OpenerDirector, base: str) -> str:
    """Extract the site brand from the homepage title (for 126 shared-inbox matching)."""
    for path in ("/", "/auth/register"):
        try:
            status, body = _request(session, base, path)
            if status != 200:
                continue
            m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            if not m:
                continue
            title = re.sub(r"<[^>]+>", "", m.group(1))
            title = re.sub(r"\s+", " ", title).strip()
            for sep in (" - ", " | ", "｜", "_"):
                title = title.split(sep)[0].strip()
            if len(title) >= 2:
                return title
        except Exception:  # noqa: BLE001
            continue
    return ""


def allowed_email_domains(
    session: urllib.request.OpenerDirector, base: str
) -> set[str]:
    """读取注册页 email_postfix 下拉框，返回站点允许的邮箱后缀（如 @gmail.com）。"""
    status, body = _request(
        session, base, "/auth/register", referer=f"{base}/auth/register"
    )
    if status != 200:
        return set()
    return {
        m.group(1).lower()
        for m in re.finditer(r'<option[^>]+value=["\'](@[^"\']+)["\']', body, re.I)
    }


def fetch_nodes(
    session: urllib.request.OpenerDirector, base: str
) -> tuple[list[str], dict]:
    status, body = _request(session, base, "/getnodelist")
    if status != 200:
        return [], {"error": f"HTTP {status}"}
    try:
        # yiyo 等站点会在 JSON 后附带 PHP Warning，不能直接 json.loads
        data = _json_from_body(body)
    except Exception:  # noqa: BLE001
        return [], {"error": "non-json"}
    if data.get("ret") != 1 or not isinstance(data.get("nodeinfo"), dict):
        return [], {"error": f"ret={data.get('ret')}"}
    nodeinfo = data["nodeinfo"]
    links = heduian.extract_links(nodeinfo)
    user = nodeinfo.get("user") or {}
    return links, {
        "node_count": len(nodeinfo.get("nodes", [])),
        "link_count": len(links),
        "protocols": dict(Counter(link.split("://", 1)[0] for link in links)),
        "plan": user.get("plan"),
        "transfer_enable": user.get("transfer_enable"),
        "email": user.get("email"),
    }


def scan_one(airport: dict) -> dict:
    name, base = airport["name"], airport["base"]
    slug = _slug(name)
    result: dict = {"name": name, "base": base, "probe": False, "registered": False,
                    "login": False, "links": [], "note": ""}
    session = _session()

    is_sspanel, probe_note = probe(session, base)
    result["probe"] = is_sspanel
    result["probe_note"] = probe_note
    if not is_sspanel:
        result["note"] = f"非 SSPanel vue 版: {probe_note}"
        return result
    if ONLY_PROBE:
        return result

    # 1) 已有账号优先：人机验证/关闭注册的站点可用 SCAN_ACCOUNTS secret 登录
    known = _known_account(base)
    if known:
        try:
            if login(session, base, known["email"], known["password"]):
                result["known_account"] = True
                result["registered"] = True
                result["login"] = True
                result["email_domain"] = known["email"].split("@")[-1]
                result["note"] = "使用已有账号登录"
                links, info = fetch_nodes(session, base)
                info = dict(info)
                info.pop("email", None)  # 不把已有账号邮箱写进公开 probe.json
                result["links"] = links
                result.update(info)
                if not links:
                    result["note"] = "已有账号登录成功，但无可用节点（可能无流量/未订阅）"
                return result
            print("    [i] 已有账号登录失败，尝试自动注册")
        except Exception as exc:  # noqa: BLE001
            print(f"    [!] 已有账号登录异常: {exc}")

    # 2) 自动注册：按注册页允许的邮箱域选择 CF 域名 / Gmail 加号别名
    code = str(airport.get("invite_code") or "0")
    allowed = allowed_email_domains(session, base)
    site_brand = _site_brand(session, base)
    cf_reg = _get_cf_register()
    gmail_reg = _get_gmail_register()
    mail126_reg = _get_126_register()
    cf_domain = ""
    if cf_reg is not None:
        cf_domain = "@" + (getattr(cf_reg, "domain", "") or os.getenv("CF_EMAIL_DOMAIN", "")).strip().lower()
    providers: list[tuple[str, object, str, str]] = []
    if allowed:
        if cf_reg is not None and cf_domain in allowed:
            providers.append(("CF", cf_reg, cf_domain, ""))
        if mail126_reg is not None and "@126.com" in allowed:
            # CF 域名被限制时，优先使用用户提供的两个 126 邮箱
            providers.append(("mail126", mail126_reg, "@126.com", ""))
        if gmail_reg is not None and "@gmail.com" in allowed:
            # 点号别名优先：不含 +，能过只允许 [A-Za-z0-9._-] 的严格校验
            providers.append(("gmail.", gmail_reg, "@gmail.com", "dots"))
            providers.append(("gmail+", gmail_reg, "@gmail.com", "plus"))
        if not providers:
            result["note"] = f"站点限制邮箱域名 {sorted(allowed)}，当前收信通道都不支持"
            return result
    else:
        # 开放域名：CF 优先；CF 被静默丢弃时用 126 / Gmail 兜底
        if cf_reg is not None:
            providers.append(("CF", cf_reg, cf_domain, ""))
        if mail126_reg is not None:
            providers.append(("mail126", mail126_reg, "@126.com", ""))
        if gmail_reg is not None:
            providers.append(("gmail.", gmail_reg, "@gmail.com", "dots"))
            providers.append(("gmail+", gmail_reg, "@gmail.com", "plus"))

    # 2a) 持久账号优先：同一站点之前注册过则直接登录。
    # 邮箱由 provider 按站点确定，密码由 ACCOUNT_SALT 派生，无需公开存密码。
    site_key = _account_key(base)
    for provider_name, provider, provider_domain, style in providers:
        try:
            email = _provider_email(provider, site_key, style)
            password = _persistent_password(site_key, provider_name)
            if login(session, base, email, password):
                result["known_account"] = True
                result["registered"] = True
                result["login"] = True
                result["email_domain"] = email.split("@")[1]
                result["email_provider"] = provider_name
                result["note"] = f"复用持久账号登录 ({provider_name})"
                links, info = fetch_nodes(session, base)
                info = dict(info)
                info.pop("email", None)
                result["links"] = links
                result.update(info)
                if not links:
                    result["note"] = f"持久账号登录成功，但无可用节点 ({provider_name})"
                return result
        except Exception as exc:  # noqa: BLE001
            print(f"    [!] 持久账号 {provider_name} 登录异常: {exc}")

    email, password = "", ""
    registered = False
    email_code_used = False
    gmail_send_succeeded = False
    for provider_name, provider, provider_domain, style in providers:
        if provider_name == "gmail+" and gmail_send_succeeded:
            # 点号别名已经成功发码到同一个 Gmail 收件箱，加号变体不会带来新结果
            continue
        try:
            email = _provider_email(provider, site_key, style)
            password = _persistent_password(site_key, provider_name)
            result["email_domain"] = email.split("@")[1]
            result["email_provider"] = provider_name
            # 2a) 先不带邮箱验证码注册（Normal 站点可以直接成功）
            if register(session, base, email, password, code=code):
                registered = True
                result["note"] = ""
                break
            # 2b) 需要邮箱验证码：发码 → 收件箱取码 → 再注册
            print(f"    [i] {provider_name} 直接注册未成功，尝试邮箱验证码流程: {_mask_email(email)}")
            sent, send_note = send_email_code(session, base, email)
            if sent:
                if provider_name.startswith("gmail"):
                    gmail_send_succeeded = True
                print(f"    [i] 发送验证码: {send_note}")
                code_value = provider.wait_code(
                    email, timeout=EMAIL_CODE_TIMEOUT,
                    site_domain=site_key, site_name=site_brand or name,
                )
                if code_value:
                    email_code_used = True
                    print(f"    [+] 收到邮箱验证码: {code_value}")
                    if register(session, base, email, password, emailcode=code_value, code=code):
                        registered = True
                        result["note"] = ""
                        break
                    result["note"] = "邮箱验证码已收到，但注册被拒"
                else:
                    result["note"] = f"{provider_name} 未收到邮箱验证码（邮箱域可能被站点屏蔽/邮件延迟）"
            else:
                result["note"] = f"发送邮箱验证码失败: {send_note}"
        except Exception as exc:  # noqa: BLE001
            print(f"    [!] {provider_name} 邮箱注册异常: {exc}")
            email, password = "", ""

    if not registered and not email_code_used:
        # 2c) 随机邮箱兜底：只对不要求邮箱验证码的站点有意义
        fallback_email, fallback_password = _random_email(), _random_password()
        try:
            if register(session, base, fallback_email, fallback_password, code=code):
                registered = True
                email, password = fallback_email, fallback_password
                result["email_domain"] = email.split("@")[1]
                result["email_provider"] = "random"
                result["note"] = "CF/Gmail 注册失败，已降级随机邮箱注册"
        except Exception as exc:  # noqa: BLE001
            print(f"    [!] 随机邮箱注册异常: {exc}")

    if not registered:
        if not result["note"]:
            result["note"] = "注册失败（可能需要邀请码/邮箱验证码/域名黑名单/人机验证）"
        return result

    result["registered"] = True
    if not login(session, base, email, password):
        result["note"] = "注册成功但登录失败"
        return result
    result["login"] = True

    links, info = fetch_nodes(session, base)
    info = dict(info)
    info.pop("email", None)  # 不把注册邮箱写进公开 probe.json
    result["links"] = links
    result.update(info)
    if not links:
        result["note"] = "登录成功但无可用节点（可能无试用流量）"
    return result


def main() -> int:
    airports = load_airports()
    print(f"[+] {SOURCE_NAME}: {len(airports)} 个机场待扫描"
          f"{'（仅探测）' if ONLY_PROBE else ''}")
    ok = 0
    for airport in airports:
        print(f"--- {airport['name']} {airport['base']} ---")
        try:
            result = scan_one(airport)
        except Exception as exc:
            print(f"  ! 异常: {exc}")
            continue
        slug = _slug(result["name"])
        print(f"  probe(SSPanel)={result.get('probe')} "
              f"registered={result.get('registered')} "
              f"login={result.get('login')} links={len(result.get('links', []))}")
        if result.get("note"):
            print(f"  note: {result['note']}")

        # 保存探测信息
        probe_file = NODES_DIR / f"scan_{slug}.probe.json"
        probe_file.write_text(
            json.dumps({k: v for k, v in result.items() if k != "links"},
                       ensure_ascii=False, indent=1) + "\n",
            encoding="utf-8",
        )
        # 保存节点
        links = result.get("links") or []
        if links:
            save_subscription(NODES_DIR / f"scan_{slug}_nodes.txt", links)
            ok += 1
    print(f"[+] {SOURCE_NAME}: {ok}/{len(airports)} 个机场出节点")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
