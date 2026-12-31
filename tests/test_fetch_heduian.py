import base64
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
spec = importlib.util.spec_from_file_location("fetch_heduian", SCRIPTS / "fetch_heduian.py")
module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(module)

USER = {"uuid": "u1", "passwd": "p1", "method": "aes-256-cfb"}


def _link(server, **extra):
    node = {"name": "t", "server": server}
    node.update(extra)
    return module.node_link(node, USER)


def test_anytls_detected():
    server = (
        "p6k.dev-asset.com;port=62357|sni=storage.bunnycdn.com|insecure=1|"
        "outside_port=5400|fp=chrome|udp=1|min_idle_session=5|"
        "idle_session_check_interval=30|idle_session_timeout=30"
    )
    link = _link(server, type=1)
    assert link.startswith("anytls://u1@p6k.dev-asset.com:5400?")
    assert "min_idle_session=5" in link


def test_vmess_relay_is_not_misclassified_as_anytls():
    # Same outside_port shape as the blog example; must stay VMess.
    server = (
        "1.1.1.1;80;2;ws;;path=/v2ray|host=baidu.com|"
        "relayserver=zz.baidu.com|outside_port=22224"
    )
    link = _link(server, type=11)
    assert link.startswith("vmess://")
    cfg = json.loads(base64.b64decode(link[8:]))
    assert cfg["add"] == "zz.baidu.com"
    assert cfg["port"] == "22224"
    assert cfg["host"] == "baidu.com"
    assert cfg["path"] == "/v2ray"
    assert cfg["net"] == "ws"


def test_vmess_port_trailing_comma():
    server = "aaa.com;13555;0;ws;;path=/anytls|host=main.akmdd.asia|outside_port=13555,"
    link = _link(server, type=11)
    cfg = json.loads(base64.b64decode(link[8:]))
    assert cfg["port"] == "13555"


def test_vmess_tls_keeps_sni_and_host():
    server = "vm.example.com;443;0;ws;tls;;path=/ws|host=cdn.example.com|sni=cdn.example.com"
    link = _link(server, type=11)
    cfg = json.loads(base64.b64decode(link[8:]))
    assert cfg["tls"] == "tls"
    assert cfg["sni"] == "cdn.example.com"
    assert cfg["host"] == "cdn.example.com"


def test_trojan_from_legacy_type():
    server = "tr.example.com;443;0;ws;tls;;path=/tr|host=cdn.example.com"
    link = _link(server, type=14)
    assert link.startswith("trojan://u1@tr.example.com:443?")
    assert "security=tls" in link
    assert "type=ws" in link
    assert "host=cdn.example.com" in link
    assert "path=%2Ftr" in link


def test_vless_reality_from_new_type():
    server = (
        "vl.example.com;443;0;tcp;tls;;|flow=xtls-rprx-vision|"
        "sni=www.example.com|fp=chrome|pbk=PUB|sid=abcd"
    )
    link = _link(server, type=17)
    assert link.startswith("vless://u1@vl.example.com:443?")
    assert "security=reality" in link
    assert "flow=xtls-rprx-vision" in link
    assert "pbk=PUB" in link
    assert "sid=abcd" in link


def test_hysteria2():
    link = _link(
        "hy.example.com;port=30811&obfs=salamander&obfs_password=k&allow_insecure=1",
        type=5,
    )
    assert link.startswith("hysteria2://")


def test_hysteria2_port_hash_host_sni():
    """SSPanel Hy2: port=外部端口#内部端口|host=SNI; old code put # into the URI."""
    link = _link("1.1.1.1;port=31123#31123|host=eplcgame.com&obfs_password=k", type=5)
    assert link.startswith("hysteria2://k@1.1.1.1:31123?")
    assert "sni=eplcgame.com" in link
    assert "#t" in link
    assert "31123#31123" not in link

    link2 = _link("tw.easylink1.com;port=13078#10550|host=hk.aaa.com&obfs_password=k", type=5)
    assert link2.startswith("hysteria2://k@tw.easylink1.com:13078?")
    assert "sni=hk.aaa.com" in link2
    assert "13078#10550" not in link2


def test_shadowsocks():
    link = _link("s18.example.com", type=1, method="aes-256-cfb")
    assert link.startswith("ss://")


def test_tuic():
    server = (
        "tuic.example.com;port=443&congestion_control=bbr&"
        "udp_relay_mode=native&zero_rtt_handshake=true|"
        "sni=tuic.example.com&alpn=h3&allow_insecure=1"
    )
    link = _link(server, type=1)
    assert link.startswith("tuic://u1:p1@tuic.example.com:443?")
    assert "congestion_control=bbr" in link
    assert "udp_relay_mode=native" in link
    assert "reduce_rtt=1" in link
    assert "allow_insecure=1" in link


def test_mixed_nodeinfo_auto_detects_each_protocol():
    nodeinfo = {
        "nodes": [
            {"raw_node": {"name": "a", "server": "p6k.dev-asset.com;port=62357|sni=s|outside_port=5400|fp=chrome|min_idle_session=5", "type": 1}},
            {"raw_node": {"name": "v", "server": "1.1.1.1;80;2;ws;;path=/v2ray|host=baidu.com|relayserver=zz.baidu.com|outside_port=22224", "type": 11}},
            {"raw_node": {"name": "h", "server": "hy.example.com;port=30811&obfs=salamander", "type": 5}},
        ],
        "nodes_muport": [{"user": USER}],
    }
    links = module.extract_links(nodeinfo)
    schemes = [link.split("://", 1)[0] for link in links]
    assert schemes == ["anytls", "vmess", "hysteria2"]
