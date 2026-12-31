import base64
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("_singbox_verify", SCRIPTS / "_singbox_verify.py")
module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(module)


def test_build_outbound_vmess_ws():
    cfg = {
        "v": "2", "ps": "x", "add": "aaa.com", "port": "14000", "id": "u1",
        "aid": "0", "net": "ws", "host": "main.example.com", "path": "/anytls",
    }
    link = "vmess://" + base64.b64encode(json.dumps(cfg).encode()).decode()
    ob = module.build_outbound(link)
    assert ob and ob["type"] == "vmess"
    assert ob["server"] == "aaa.com"
    assert ob["server_port"] == 14000
    assert ob["transport"]["path"] == "/anytls"


def test_build_outbound_anytls_and_hysteria2():
    anytls = (
        "anytls://u1@example.com:443?sni=example.com&insecure=1&fp=chrome&"
        "min_idle_session=5&idle_session_check_interval=30s&idle_session_timeout=30s#n"
    )
    ob = module.build_outbound(anytls)
    assert ob["type"] == "anytls"
    assert ob["server_port"] == 443
    assert ob["min_idle_session"] == 5

    hy2 = "hysteria2://pw@example.com:31123?obfs-password=pw&sni=sni.example.com#n"
    ob = module.build_outbound(hy2)
    assert ob["type"] == "hysteria2"
    assert ob["tls"]["server_name"] == "sni.example.com"
