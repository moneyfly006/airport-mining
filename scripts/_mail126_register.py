#!/usr/bin/env python3
"""126.com 邮箱验证码读取器（SSPanel 注册兜底）。

很多 SSPanel 站点限制注册邮箱域名（@126.com/@163.com/@qq.com 等），
CF 自有域名会被拒绝。这里使用 MAIL126_ACCOUNTS 里的两个 126 邮箱
（JSON: [{"email": "...", "imap_password": "..."}]），通过 IMAP 收验证码。

126.com IMAP 必须先发送 ID 命令，否则 SELECT 会返回
"Unsafe Login. Please contact kefu@188.com for help"。

注意：126.com 不支持 Gmail 那种 +tag 子地址（已实测），因此同一个站点
每次使用同一个基础邮箱；账号复用依赖 ACCOUNT_SALT 派生出的稳定密码。
"""
from __future__ import annotations

import email
import hashlib
import imaplib
import json
import os
import time
from datetime import timezone
from email.utils import parsedate_to_datetime

from _cf_mail import CODE_PATTERNS, _extract_code_from_mail, _html_to_text


class Mail126Register:
    def __init__(self) -> None:
        raw = os.getenv("MAIL126_ACCOUNTS", "").strip()
        try:
            data = json.loads(raw) if raw else []
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"MAIL126_ACCOUNTS 不是合法 JSON: {exc}") from exc
        accounts = []
        for item in data if isinstance(data, list) else []:
            if not isinstance(item, dict):
                continue
            addr = str(item.get("email") or item.get("address") or "").strip()
            pw = str(item.get("imap_password") or item.get("password") or "").strip()
            if addr and pw and "@" in addr:
                accounts.append({"email": addr, "imap_password": pw})
        if not accounts:
            raise RuntimeError("MAIL126_ACCOUNTS 为空")
        self.accounts = accounts
        self._start_times: dict[str, float] = {}

    def account_for(self, domain: str) -> dict:
        idx = int(hashlib.sha256(domain.lower().encode("utf-8")).hexdigest(), 16) % len(self.accounts)
        return self.accounts[idx]

    def email_for_domain(self, domain: str, style: str = "") -> str:
        addr = self.account_for(domain)["email"]
        self._start_times[addr] = time.time()
        return addr

    def new_email(self, style: str = "") -> str:
        # scanner 应优先调用 email_for_domain 以按站点选择账号
        addr = self.accounts[0]["email"]
        self._start_times[addr] = time.time()
        return addr

    @staticmethod
    def _body_text(msg) -> str:
        chunks: list[str] = []
        parts = msg.walk() if msg.is_multipart() else [msg]
        for part in parts:
            ctype = part.get_content_type()
            if ctype not in ("text/plain", "text/html"):
                continue
            try:
                payload = part.get_payload(decode=True)
                if payload:
                    text = payload.decode("utf-8", "replace")
                    chunks.append(_html_to_text(text) if ctype == "text/html" else text)
            except Exception:  # noqa: BLE001
                pass
        return " ".join(chunks)

    def _connect(self, account: dict) -> imaplib.IMAP4_SSL:
        imap = imaplib.IMAP4_SSL("imap.126.com", 993, timeout=30)
        imap.login(account["email"], account["imap_password"])
        # 必须带合法 support-email；"x@x" 会让 126 返回 Parse command error
        imap.xatom(
            "ID",
            '("name" "airport-mining" "version" "1.0" "vendor" "airport-mining" '
            f'"support-email" "{account["email"]}")',
        )
        return imap

    @staticmethod
    def _folders(imap: imaplib.IMAP4_SSL) -> list[str]:
        folders = ["INBOX"]
        try:
            typ, data = imap.list()
            for line in data or []:
                text = line.decode("utf-8", "replace") if isinstance(line, bytes) else str(line)
                if "\\Junk" in text:
                    # 文件夹名可能是 modified UTF-7 (&V4NXPpCuTvY-)
                    import re

                    m = re.search(r'"([^"]+)"\s*$', text)
                    if m and m.group(1) not in folders:
                        folders.append(m.group(1))
        except Exception:  # noqa: BLE001
            pass
        return folders

    @staticmethod
    def _matches_site(msg, site_domain: str, site_name: str = "", body: str = "") -> bool:
        if not site_domain:
            return True
        text = " ".join([
            str(msg.get("From") or ""),
            str(msg.get("Subject") or ""),
            body or "",
        ]).lower()
        candidates: set[str] = set()
        for value in (site_domain, site_name):
            raw = (value or "").lower().strip().strip(".")
            if not raw:
                continue
            candidates.add(raw)
            for label in raw.split("."):
                # 站点邮箱常来自 gmail/第三方，正文/主题/发件人里至少会有主域名标签
                if len(label) >= 4:
                    candidates.add(label)
                    # huojian999.xyz 的验证码来自 huojian.email；去掉尾部数字再匹配
                    import re

                    stem = re.sub(r"\d+$", "", label)
                    if len(stem) >= 4:
                        candidates.add(stem)
        generic = {
            "gmail.com", "126.com", "163.com", "qq.com", "outlook.com", "hotmail.com",
            "mail", "email", "noreply", "aliyun", "root", "user", "www", "vip", "site",
            "cloud", "com", "net", "org", "xyz", "asia", "live", "sina",
        }
        for cand in candidates:
            if cand in generic:
                continue
            if cand and cand in text:
                return True
        return False

    def _search(
        self, imap: imaplib.IMAP4_SSL, account: dict, site_domain: str, site_name: str = ""
    ) -> str:
        started = self._start_times.get(account["email"], 0)
        date_text = time.strftime("%d-%b-%Y", time.localtime(started or time.time()))
        for folder in self._folders(imap):
            typ, _ = imap.select(folder)
            if typ != "OK":
                continue
            try:
                typ, data = imap.search(None, "SINCE", date_text)
            except imaplib.IMAP4.error:
                typ, data = imap.search(None, "ALL")
            ids = data[0].split() if data and data[0] else []
            for mid in reversed(ids[-40:]):
                typ, md = imap.fetch(mid, "(RFC822)")
                if not md or not md[0] or not isinstance(md[0], tuple):
                    continue
                msg = email.message_from_bytes(md[0][1])
                body = self._body_text(msg)
                if not self._matches_site(msg, site_domain, site_name, body):
                    continue
                # 同一账号可能同时收多个站点验证码，必须按时间过滤
                if started:
                    date_hdr = str(msg.get("Date") or "")
                    if date_hdr:
                        try:
                            dt = parsedate_to_datetime(date_hdr)
                            if dt.tzinfo is None:
                                dt = dt.replace(tzinfo=timezone.utc)
                            if dt.timestamp() < started - 60:
                                continue
                        except Exception:  # noqa: BLE001
                            pass
                subject = str(msg.get("Subject") or "")
                code = _extract_code_from_mail(
                    {"subject": subject, "text": body, "html": body}, CODE_PATTERNS
                )
                if code:
                    return code
        return ""

    def wait_code(
        self, email_addr: str, timeout: int = 60, site_domain: str = "", site_name: str = ""
    ) -> str:
        account = next((a for a in self.accounts if a["email"].lower() == email_addr.lower()), None)
        if account is None:
            return ""
        deadline = time.time() + timeout
        imap = None
        try:
            while time.time() < deadline:
                try:
                    if imap is None:
                        imap = self._connect(account)
                    imap.noop()
                    code = self._search(imap, account, site_domain, site_name)
                    if code:
                        return code
                except (imaplib.IMAP4.error, OSError, EOFError) as exc:
                    print(f"    [!] 126 IMAP 读取异常，重连继续: {exc}")
                    try:
                        if imap is not None:
                            imap.logout()
                    except Exception:  # noqa: BLE001
                        pass
                    imap = None
                time.sleep(5)
        finally:
            self._start_times.pop(email_addr, None)
            try:
                if imap is not None:
                    imap.logout()
            except Exception:  # noqa: BLE001
                pass
        return ""
