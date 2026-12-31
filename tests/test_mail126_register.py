import email
import importlib.util
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

os.environ["MAIL126_ACCOUNTS"] = json.dumps([
    {"email": "moneyfly001@126.com", "imap_password": "imap-pass-1"},
    {"email": "moneyfly002@126.com", "imap_password": "imap-pass-2"},
])
spec = importlib.util.spec_from_file_location("_mail126_register", SCRIPTS / "_mail126_register.py")
module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(module)


def test_account_selection_is_stable():
    reg = module.Mail126Register()
    first = reg.email_for_domain("easier.site")
    second = reg.email_for_domain("easier.site")
    assert first == second
    assert first in ("moneyfly001@126.com", "moneyfly002@126.com")
    assert reg.email_for_domain("huojian999.xyz") in ("moneyfly001@126.com", "moneyfly002@126.com")


def test_site_match_uses_from_domain():
    msg = email.message_from_string(
        "From: no-reply@easier.site\nTo: moneyfly001@126.com\n"
        "Subject: 注册验证码\n\ncode 123456\n"
    )
    assert module.Mail126Register._matches_site(msg, "easier.site") is True
    assert module.Mail126Register._matches_site(msg, "huojian999.xyz") is False
