#!/usr/bin/env python3
"""Gmail 加号别名收码器。

很多 SSPanel 站点把注册邮箱限制在 @gmail.com / @qq.com / @outlook.com / @163.com
（classifier 标签「限制注册(邮箱)」）。CF 自有域名会被注册接口直接拒绝，此时用
GMAIL_BASE 的 +tag 别名注册，再通过 Gmail IMAP 按收件人搜索验证码。

环境变量：
  GMAIL_BASE          主邮箱，如 moneyflysubssr@gmail.com
  GMAIL_APP_PASSWORD  Gmail App Password（不是账号密码）

只做读信，不删除/标记邮件；别名每次唯一，按 to: 搜索，避免复用旧验证码。
"""
from __future__ import annotations

import email
import hashlib
import imaplib
import os
import random
import re
import secrets
import time
from datetime import timezone
from email.utils import parsedate_to_datetime

from _cf_mail import CODE_PATTERNS, _extract_code_from_mail, _html_to_text


class GmailAliasRegister:
    def __init__(self) -> None:
        self.base = os.getenv("GMAIL_BASE", "").strip()
        self.password = os.getenv("GMAIL_APP_PASSWORD", "").strip()
        if not self.base or not self.password:
            raise RuntimeError("GMAIL_BASE / GMAIL_APP_PASSWORD 未设置")
        if "@" not in self.base:
            raise RuntimeError("GMAIL_BASE 格式错误")
        self.local, self.domain = self.base.split("@", 1)
        self._start_times: dict[str, float] = {}
        self._used_aliases: set[str] = set()

    def new_email(self, style: str = "dots") -> str:
        """生成 Gmail 别名。

        - dots: 点号别名（money.fly.subssr@gmail.com），不含 +，兼容只允许
          [A-Za-z0-9._-] 的严格邮箱校验；
        - plus: 加号别名（moneyflysubssr+sp...@gmail.com）。
        """
        if style == "plus":
            addr = f"{self.local}+sp{secrets.token_hex(5)}@{self.domain}"
            self._used_aliases.add(addr)
            self._start_times[addr] = time.time()
            return addr
        base = self.local.split("+", 1)[0].replace(".", "")
        if len(base) < 3:
            addr = f"{base}+sp{secrets.token_hex(5)}@{self.domain}"
            self._used_aliases.add(addr)
            self._start_times[addr] = time.time()
            return addr
        gaps = list(range(1, len(base)))
        for _ in range(50):
            count = min(len(gaps), random.choice((1, 2, 2, 3)))
            picks = sorted(random.sample(gaps, count))
            parts, prev = [], 0
            for gap in picks:
                parts.append(base[prev:gap])
                prev = gap
            parts.append(base[prev:])
            addr = ".".join(parts) + "@" + self.domain
            if addr not in self._used_aliases:
                self._used_aliases.add(addr)
                self._start_times[addr] = time.time()
                return addr
        # 极端情况：退回加号别名
        addr = f"{self.local}+sp{secrets.token_hex(5)}@{self.domain}"
        self._used_aliases.add(addr)
        self._start_times[addr] = time.time()
        return addr

    def email_for_domain(self, domain: str, style: str = "dots") -> str:
        """Deterministic Gmail alias per site, so a previous account can be reused."""
        base = self.local.split("+", 1)[0].replace(".", "")
        digest = hashlib.sha256(domain.lower().encode("utf-8")).hexdigest()
        if style == "plus" or len(base) < 3:
            addr = f"{base}+{digest[:10]}@{self.domain}"
        else:
            gaps = list(range(1, len(base)))
            count = 1 + int(digest[0], 16) % min(3, max(1, len(gaps)))
            picks = sorted({gaps[int(digest[i + 1], 16) % len(gaps)] for i in range(count)})
            parts, prev = [], 0
            for gap in picks:
                parts.append(base[prev:gap])
                prev = gap
            parts.append(base[prev:])
            addr = ".".join(parts) + "@" + self.domain
        self._used_aliases.add(addr)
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

    def _connect(self) -> imaplib.IMAP4_SSL:
        imap = imaplib.IMAP4_SSL("imap.gmail.com", timeout=30)
        imap.login(self.base, self.password)
        return imap

    @staticmethod
    def _folders(imap: imaplib.IMAP4_SSL) -> list[str]:
        """INBOX + 垃圾箱 + 全部邮件（Gmail 中文账号的文件夹名是 modified UTF-7）。"""
        folders = ["INBOX"]
        try:
            typ, data = imap.list()
            for line in data or []:
                text = line.decode("utf-8", "replace") if isinstance(line, bytes) else str(line)
                if "\\Junk" in text or "\\All" in text:
                    m = re.search(r'"([^"]+)"\s*$', text)
                    if m and m.group(1) not in folders:
                        folders.append(m.group(1))
        except Exception:  # noqa: BLE001
            pass
        return folders

    def _search(self, imap: imaplib.IMAP4_SSL, email_addr: str) -> str:
        for folder in self._folders(imap):
            typ, _ = imap.select(folder)
            if typ != "OK":
                continue
            try:
                typ, data = imap.search(None, "X-GM-RAW", f'"to:{email_addr}"')
            except imaplib.IMAP4.error:
                typ, data = imap.search(None, "ALL")
            ids = data[0].split() if data and data[0] else []
            for mid in reversed(ids[-30:]):
                typ, md = imap.fetch(mid, "(RFC822)")
                if not md or not md[0] or not isinstance(md[0], tuple):
                    continue
                msg = email.message_from_bytes(md[0][1])
                # Gmail 忽略点号，to: 搜索会带出主邮箱/其它点号别名的旧邮件。
                # 必须按实际 To/Delivered-To 精确过滤，否则会拿旧验证码去注册。
                to_text = " ".join(
                    str(msg.get(h, "") or "") for h in ("To", "Delivered-To", "X-Original-To")
                ).lower()
                if email_addr.lower() not in to_text:
                    continue
                started = self._start_times.get(email_addr, 0)
                if started:
                    date_hdr = str(msg.get("Date") or "")
                    if date_hdr:
                        try:
                            dt = parsedate_to_datetime(date_hdr)
                            if dt.tzinfo is None:
                                dt = dt.replace(tzinfo=timezone.utc)
                            if dt.timestamp() < started - 30:
                                continue
                        except Exception:  # noqa: BLE001
                            pass
                subject = str(msg.get("Subject") or "")
                body = self._body_text(msg)
                code = _extract_code_from_mail(
                    {"subject": subject, "text": body, "html": body}, CODE_PATTERNS
                )
                if code:
                    return code
        return ""

    def wait_code(self, email_addr: str, timeout: int = 60, site_domain: str = "", site_name: str = "") -> str:
        deadline = time.time() + timeout
        imap = None
        try:
            while time.time() < deadline:
                try:
                    if imap is None:
                        imap = self._connect()
                    imap.noop()
                    code = self._search(imap, email_addr)
                    if code:
                        return code
                except (imaplib.IMAP4.error, OSError, EOFError) as exc:
                    print(f"    [!] Gmail IMAP 读取异常，重连继续: {exc}")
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
