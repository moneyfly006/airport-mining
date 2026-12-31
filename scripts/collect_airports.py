#!/usr/bin/env python3
"""机场清单聚合器 — 多源搜集 + 状态记录 + 增量对比 + 白名单优先

需求（2026-08）：
  1. 搜集所有机场列表（多个 GitHub 源，有人专门整理的）
  2. 逐个排查（SSPanel vue 版？可邮箱注册？出节点？）
  3. 不符合的排除，符合的保留并做好记录
  4. 下次优先扫描白名单机场
  5. 继续排查新增机场，与上次对比，保留新增的符合项

数据流：
  [GitHub 源] → 提取域名 → 归一化 → 与 registry 对比
      ├─ 新增域名 → 加入待排查队列
      └─ 已知白名单 → 优先扫描
  → 逐个扫描（复用 scan_sspanel_airports 的 probe/register/fetch）
  → 写回 registry（状态: pending/qualified/excluded/failed）
  → 白名单 = qualified 的机场

状态文件（进仓库，跨 CI 运行持久）：
  artifacts/airport_registry.json
    {
      "version": "...",
      "updated_at": "...",
      "sources": {源名: {fetched_at, domains}},
      "airports": {
        "heduian.my": {
          "name": "heduian",
          "base": "https://www.heduian.my",
          "sources": ["builtin"],
          "first_seen": "...",
          "last_scanned": "...",
          "status": "qualified",       # pending/qualified/excluded/failed
          "probe": true,               # SSPanel vue 版
          "registered": true,
          "node_count": 20,
          "link_count": 20,
          "note": ""
        }
      },
      "whitelist": ["heduian.my"]      # status=qualified 的域名（扫描优先）
    }

环境变量：
  AIRPORTS_REFRESH=1        强制重新抓取所有源（默认: 仅抓取未抓取过的源）
  AIRPORTS_RESET=1          清空 registry 重新开始（小心使用）
  SCAN_ONLY_PROBE=1         只探测不注册
  SCAN_AIRPORTS             追加机场 JSON（同 scan_sspanel_airports）
  COLLECT_SOURCES           逗号分隔的源名子集（默认全部）

输出：
  artifacts/airport_registry.json  状态文件
  nodes/scan_<slug>_nodes.txt      每个 qualified 机场的节点
  nodes/scan_<slug>.probe.json     探测明细
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import scan_sspanel_airports as scan  # noqa: E402  复用探测/注册/拉节点
from _repo_paths import NODES_DIR  # noqa: E402

# registry 放 nodes/ 下（artifacts/ 被 gitignore，无法跨 CI 持久化增量对比）
REGISTRY_FILE = NODES_DIR / "airport_registry.json"
CLASSIFIER_DIR = (Path(__file__).resolve().parent.parent / "src" / "database"
                  / "sspanel_hosts" / "classifier")
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0"

# 多源机场清单（有人专门整理，定期更新）。值为 (repo, path, 解析函数)。
# 解析函数: (text) -> list[str] 返回域名列表
SOURCES: dict[str, dict] = {
    "builtin": {
        "domains": ["heduian.my"],
        "fetched": True,  # 内建，无需抓取
    },
    "jichang-tuijian": {
        "url": "https://raw.githubusercontent.com/jctz123/jichang-tuijian/main/README.md",
        "kind": "markdown",
    },
    "dijiajichang": {
        "url": "https://raw.githubusercontent.com/KaWaIDeSuNe/dijiajichang/main/README.md",
        "kind": "markdown",
    },
    "xingjiabijichang": {
        "url": "https://raw.githubusercontent.com/KaWaIDeSuNe/xingjiabijichang/main/README.md",
        "kind": "markdown",
    },
    "cheap-airports": {
        "url": "https://raw.githubusercontent.com/jichangtuijian-cheap/cheap-airports/main/README.md",
        "kind": "markdown",
    },
    "vpn-deep-test": {
        "url": "https://raw.githubusercontent.com/ChaselDutt/VPN-Deep-Test/main/README.md",
        "kind": "markdown",
    },
    "airport-recommendations-2026": {
        "url": "https://raw.githubusercontent.com/everett7623/airport-recommendations-2026/main/data/airports.json",
        "kind": "airports-json",
    },
    "telegram-group": {
        "url": "https://raw.githubusercontent.com/itgoyo/TelegramGroup/master/README.md",
        "kind": "markdown",
    },
    # sspanel-mining: 优先消费本仓库 collector/classifier 最新 CSV（每轮更新）；
    # 本地没有时回退 lkmvip 远程仓库（881 个 CSV 快照，最新 2025-11-03）。
    # kind=sspanel-csv-latest 用本地最新文件，或 GitHub API 动态定位最新 CSV。
    "sspanel-mining": {
        "url": ("https://api.github.com/repos/lkmvip/sspanel-mining/contents/"
                "src/database/sspanel_hosts/classifier"),
        "kind": "sspanel-csv-latest",
        # 只取能邮箱注册的候选（其余分类作为参考记录，不进扫描队列）
        "include_labels": ["Normal", "Email Validation"],
        # 限制注册(邮箱) 也纳入尝试（黑名单域名可能只封部分邮箱，随机邮箱可过）
        "include_labels_ext": ["限制注册(邮箱)"],
    },
    # lkmvip 远程 881 个历史 classifier 快照的候选并集：本地只有 253 个快照，
    # 远程历史能补出更多曾经可注册的 SSPanel（2023-2025），单独标注、逐轮验证。
    "sspanel-mining-remote-union": {
        "url": ("https://api.github.com/repos/lkmvip/sspanel-mining/contents/"
                "src/database/sspanel_hosts/classifier"),
        "raw_base": ("https://raw.githubusercontent.com/lkmvip/sspanel-mining/main/"
                     "src/database/sspanel_hosts/classifier/"),
        "kind": "sspanel-csv-remote-union",
        "include_labels": ["Normal", "Email Validation"],
        "include_labels_ext": ["限制注册(邮箱)"],
    },
    # 本仓库历史 classifier CSV 并集：最新一轮只覆盖 371 个站点，历史快照里
    # 还有更多曾经可注册的 SSPanel 站点；按候选标签并集补进扫描队列。
    "local-classifier-union": {
        "kind": "local-sspanel-csv-union",
        "dir": "src/database/sspanel_hosts/classifier",
        "include_labels": ["Normal", "Email Validation"],
        "include_labels_ext": ["限制注册(邮箱)"],
    },
    # hwanz/SSR-V2ray-Trojan: 2026 机场推荐与评测（18k+ stars，2026-08 活跃）
    # 54 个机场区块，官网多带 /#/register?code= 邀请码链接 → 域名 + 邀请码一并入库
    "hwanz-airports": {
        "url": "https://raw.githubusercontent.com/hwanz/SSR-V2ray-Trojan/main/README.md",
        "kind": "markdown-with-code",
    },
    # 2026-12 新增：全网/GitHub 搜到的机场推荐清单（README 里带注册链接）
    "nigewen-airports": {
        "url": "https://raw.githubusercontent.com/nigewen/vpn_airport-note/main/README.md",
        "kind": "markdown-with-code",
    },
    "vpn-proxy-bot-airports": {
        "url": "https://raw.githubusercontent.com/vpn-proxy-bot/VPN-SSR-V2ray-Trojan/main/README.md",
        "kind": "markdown-with-code",
    },
    "songwenquan-airports": {
        "url": "https://raw.githubusercontent.com/songwenquan1985/cheap-vpn-airport/main/README.md",
        "kind": "markdown-with-code",
    },
    # 动态 GitHub 搜索：每轮找最近更新的机场推荐仓库并解析 README，避免只依赖静态源
    "github-search-airports": {
        "kind": "github-search",
        # 关键词太宽（如“机场 推荐”）会拉进上千个非 SSPanel 域名，这里定向找 SSPanel 候选
        "query": "sspanel 机场 in:name,description,readme",
        "limit": 10,
    },
}

# 明显非机场的域名（交易所/社交/导航/服务商）：域名中包含以下 token 即跳过
# （用 (^|\.) 前缀 + (\.|$) 边界，避免误杀 dabai.in / kuaizai.xyz / heduian.my）
_SKIP_RE = re.compile(
    r"(^|\.)(github|raw\.github|t\.me|telegram|twitter|x|youtube|youtu\.be|bilibili|binance|okx|"
    r"bitget|bybit|htx|mexc|wise|imgur|telegra|img\.shields|creativecommons|"
    r"nssurge|visitor-badge|laobi|komarev|star-history|opencode|ghproxy|jsdelivr|ecosyste|"
    r"w3\.org|giter|awesome|go\.uukk|cdn|githubusercontent|apache|gnu|mit|mozilla|"
    r"play\.google|teleme|tg10000|botostore|botsarchive|hackmd|volcengine|thedevs|"
    r"fastclip|hamibot|gmgn|0xnav|debot|infotelbot|meta\.appinn|racknerd|hostbrr|niceduck|"
    r"vps\.dance|geph|sms-activate|accounts|promote|shop|faka|dash|h5|"
    r"web01|web1|inv06|ivt01|a22|ftzaff|qytaff|lcgoto|go2lk|pages\.dev|"
    r"go\.chynet|go\.dginv|asus\.im|apple\.com|codeberg\.org|ietf\.org|"
    r"shadowsocks\.org|v2fly\.org|wireguard\.com|hysteria\.network|wikipedia\.org|cloudflare\.com)(\.|$)"
)

# 机场推荐页常用的跳转短链：先解析到实际机场域名，再决定是否加入候选。
_SHORTENER_RE = re.compile(
    r"(^|\.)(?:go\.uukk\.de|go2lk\.pages\.dev|sink\.cheapairports\.dpdns\.org|"
    r"lcgoto\.com|go\.chynet\.net|go\.dginv\.com|ftzaff\.com|ivt01\.com|qytaff\.com)(\.|$)",
    re.I,
)
_RESOLVE_CACHE: dict[str, str] = {}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def fetch_text(url: str) -> str:
    headers = {"User-Agent": UA}
    token = os.getenv("GITHUB_TOKEN", "").strip() or os.getenv("GH_TOKEN", "").strip()
    if token and ("api.github.com" in url or "raw.githubusercontent.com" in url):
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=25) as resp:
        return resp.read().decode("utf-8", errors="replace")


# 最近一次 sspanel-csv-latest 源实际使用的 CSV 文件名（写入 registry 便于追溯）
_LAST_CSV_NAME = ""


def fetch_latest_sspanel_csv(api_dir_url: str) -> str:
    """取最新 classifier CSV：优先仓库里 collector 刚产出的本地文件。

    之前这里只读 lkmvip 远程仓库（最新 2025-11 CSV，约 45 个域名），
    完全忽略了本仓库每轮新生成的 mining_*.csv，导致新发现的 SSPanel 站点进不了扫描队列。
    本地没有文件时才回退到 GitHub API（带 GITHUB_TOKEN 避免匿名 403 限流）。
    """
    global _LAST_CSV_NAME
    local_dir = CLASSIFIER_DIR
    local_files = sorted(local_dir.glob("mining_*.csv")) if local_dir.is_dir() else []
    if local_files:
        latest_local = local_files[-1]
        _LAST_CSV_NAME = latest_local.name
        print(f"  [sspanel-mining] 最新本地 CSV: {latest_local.name}")
        return latest_local.read_text(encoding="utf-8", errors="replace")

    listing = json.loads(fetch_text(api_dir_url))
    csv_names = sorted(
        f["name"] for f in listing
        if isinstance(f, dict) and f.get("name", "").endswith(".csv")
    )
    if not csv_names:
        raise RuntimeError(f"classifier 目录无 CSV: {api_dir_url}")
    latest = csv_names[-1]
    _LAST_CSV_NAME = latest
    import urllib.parse as _up

    raw_url = (
        "https://raw.githubusercontent.com/lkmvip/sspanel-mining/main/"
        f"src/database/sspanel_hosts/classifier/{_up.quote(latest)}"
    )
    print(f"  [sspanel-mining] 最新 CSV: {latest}")
    return fetch_text(raw_url)


def _clean_domain(raw: str) -> str:
    dom = raw.strip().lower().rstrip(".,;:)]}>\"'")
    # 去掉路径/query/fragment（保留域名 + 可能的端口）
    dom = dom.split("/")[0].split("?")[0].split("#")[0]
    if "@" in dom:
        dom = dom.rsplit("@", 1)[1]
    # 允许 host:port（部分推荐站机场直接暴露非标端口）；拒绝其他杂字符
    if not re.fullmatch(r"[a-z0-9.-]+(?::\d{1,5})?", dom):
        return ""
    # 去掉开头的 www.（机场域名通常 www 与裸域等价）
    if dom.startswith("www."):
        dom = dom[4:]
    return dom


def _host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return ""


def _extract_invite_code(url: str) -> str:
    for pat in (
        r"(?:register|signup)[^?#]*[?&]code=([A-Za-z0-9_-]+)",
        r"[?&](?:code|aff|aff_code|invite_code|invitation_code)=([A-Za-z0-9_-]+)",
        r"[?&]c=([A-Za-z0-9_-]{4,})",
    ):
        m = re.search(pat, url or "", re.I)
        if m:
            return m.group(1)
    return ""


def _resolve_short_url(url: str, depth: int = 0) -> str:
    """解析 go.uukk / go2lk / sink.cheapairports 等跳转短链到最终机场 URL。

    只对 _SHORTENER_RE 命中的域名发请求，避免误抓 GitHub / t.me 等无关链接。
    返回空串表示解析失败，调用方应跳过。
    """
    key = (url or "").strip()
    if not key:
        return ""
    if key in _RESOLVE_CACHE:
        return _RESOLVE_CACHE[key]
    host = _host_of(key)
    if not _SHORTENER_RE.search(host):
        return key
    if depth > 3:
        return ""

    headers = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    }
    try:
        with urllib.request.urlopen(
            urllib.request.Request(key, headers=headers), timeout=8
        ) as resp:
            final = resp.geturl()
            ctype = (resp.headers.get("Content-Type") or "").lower()
            body = resp.read(65536).decode("utf-8", "replace") if "html" in ctype else ""
    except Exception:  # noqa: BLE001
        _RESOLVE_CACHE[key] = ""
        return ""

    final_host = _host_of(final)
    if final and final != key and final_host and not _SHORTENER_RE.search(final_host):
        _RESOLVE_CACHE[key] = final
        return final
    if body:
        candidates = []
        for pat in (
            r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\'][^"\']*url=([^"\';]+)',
            r'(?:location\.href|window\.location(?:\.href)?|location\.replace|location\.assign)\s*\(\s*["\']([^"\']+)',
            r'(?:location\.href|window\.location(?:\.href)?)\s*=\s*["\']([^"\']+)',
        ):
            candidates.extend(re.findall(pat, body, re.I))
        for cand in candidates:
            cand = urllib.parse.urljoin(final or key, cand.strip())
            resolved = _resolve_short_url(cand, depth + 1)
            if resolved and not _SHORTENER_RE.search(_host_of(resolved)):
                _RESOLVE_CACHE[key] = resolved
                return resolved
    _RESOLVE_CACHE[key] = ""
    return ""


def _resolve_url(url: str) -> str:
    """对短链解析，普通 URL 原样返回。"""
    host = _host_of(url)
    if host and _SHORTENER_RE.search(host):
        return _resolve_short_url(url)
    return url


def _resolve_urls(urls: list[str]) -> dict[str, str]:
    """并发解析一组 URL（推荐页一次几十个短链，串行会拖到十几分钟）。"""
    unique = list(dict.fromkeys(u for u in urls if u))
    if not unique:
        return {}
    result: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = {pool.submit(_resolve_url, u): u for u in unique}
        for future, original in futures.items():
            try:
                result[original] = future.result()
            except Exception:  # noqa: BLE001
                result[original] = ""
    return result


# 全局: 域名 -> SSPanel Mining 分类标签（供 registry 参考记录）
_SSPANEL_LABELS: dict[str, str] = {}
# 全局: 域名 -> 注册邀请码（从注册链接提取，供 registry 参考）
_INVITE_CODES: dict[str, str] = {}


def parse_markdown_domains(text: str) -> list[str]:
    # 统一走带短链解析/邀请码提取的版本
    return parse_markdown_with_codes(text)


def parse_markdown_with_codes(text: str) -> list[str]:
    """markdown 链接解析 + 短链解析 + 提取注册邀请码。

    匹配 [名称](https://域名/.../register?code=XXX) 或裸 URL；
    域名入 found，code 写入 _INVITE_CODES（供 registry 参考）。
    """
    found: set[str] = set()
    urls = [
        m.group(0).rstrip(".,;)]}>\"'")
        for m in re.finditer(r"https?://([^\s)\]]+)", text)
    ]
    resolved = _resolve_urls(urls)
    for url in urls:
        final = resolved.get(url, "")
        if not final:
            continue
        um = re.match(r"https?://([^/]+)", final)
        if not um:
            continue
        dom = _clean_domain(um.group(1))
        if not dom or _SKIP_RE.search(dom) or "." not in dom:
            continue
        found.add(dom)
        code = _extract_invite_code(final) or _extract_invite_code(url)
        if code and dom not in _INVITE_CODES:
            _INVITE_CODES[dom] = code
    return sorted(found)


def parse_airports_json(text: str) -> list[str]:
    lines = [l for l in text.splitlines() if not l.strip().startswith("//")]
    data = json.loads("\n".join(lines))
    found: set[str] = set()
    airports: list[dict] = []
    for category in data.get("categories", {}).values():
        airports.extend(category.get("airports", []))
    # 推荐站里还有 no_aff / directory_only 两个独立列表，之前完全没读到
    for key in ("no_aff", "directory_only"):
        airports.extend(data.get(key) or [])
    raw_urls: list[str] = []
    for airport in airports:
        if not isinstance(airport, dict):
            continue
        for key in ("url", "website", "official", "register"):
            raw_url = airport.get(key)
            if raw_url:
                raw_urls.append(str(raw_url))
    resolved = _resolve_urls(raw_urls)
    for raw_url in raw_urls:
        final = resolved.get(raw_url, "")
        if not final:
            continue
        m = re.match(r"https?://([^/]+)", final)
        if not m:
            continue
        dom = _clean_domain(m.group(1))
        if not dom or _SKIP_RE.search(dom):
            continue
        found.add(dom)
        code = _extract_invite_code(final) or _extract_invite_code(raw_url)
        if code and dom not in _INVITE_CODES:
            _INVITE_CODES[dom] = code
    return sorted(found)


def fetch_github_search(spec: dict) -> list[str]:
    """用 GitHub Search API 找最近更新的机场推荐仓库，再解析各自 README。"""
    query = str(spec.get("query") or "机场 推荐").strip()
    limit = max(1, min(int(spec.get("limit", 20)), 50))
    api_url = (
        "https://api.github.com/search/repositories?q="
        + urllib.parse.quote(query)
        + f"&sort=updated&order=desc&per_page={limit}"
    )
    data = json.loads(fetch_text(api_url))
    readme_urls = []
    for repo in data.get("items") or []:
        if not isinstance(repo, dict):
            continue
        full_name = str(repo.get("full_name") or "").strip()
        branch = str(repo.get("default_branch") or "main").strip()
        if full_name:
            readme_urls.append(
                f"https://raw.githubusercontent.com/{full_name}/{branch}/README.md"
            )

    def one(url: str) -> str:
        try:
            return fetch_text(url)
        except Exception:  # noqa: BLE001
            return ""

    domains: set[str] = set()
    with ThreadPoolExecutor(max_workers=8) as pool:
        for text in pool.map(one, readme_urls):
            if text:
                domains.update(parse_markdown_with_codes(text))
    return sorted(domains)


def parse_sspanel_csv(text: str, include: set[str], include_ext: set[str]) -> list[str]:
    """SSPanel Mining CSV: url,label 两列。只返回 include 分类的站点域名。

    也把 exclude 分类写进全局 _SSPANEL_LABELS 供 registry 记录。
    """
    import csv
    import io

    found: set[str] = set()
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        url = str(row.get("url", "")).strip()
        label = str(row.get("label", "")).strip()
        if not url:
            continue
        m = re.match(r"https?://([^/]+)", url)
        if not m:
            continue
        dom = _clean_domain(m.group(1))
        if not dom:
            continue
        if label in include or label in include_ext:
            found.add(dom)
        _SSPANEL_LABELS[dom] = label
    return sorted(found)


def parse_local_sspanel_csv_union(spec: dict) -> tuple[list[str], int]:
    """读取本仓库全部 classifier/mining_*.csv，返回候选标签的域名并集。

    越新的文件越晚解析，_SSPANEL_LABELS 会被最新一轮的标签覆盖。
    """
    dir_path = Path(__file__).resolve().parent.parent / spec["dir"]
    files = sorted(dir_path.glob("mining_*.csv")) if dir_path.is_dir() else []
    include = set(spec.get("include_labels", []))
    include_ext = set(spec.get("include_labels_ext", []))
    found: set[str] = set()
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        found.update(parse_sspanel_csv(text, include, include_ext))
    return sorted(found), len(files)


def fetch_remote_sspanel_union(spec: dict) -> tuple[list[str], int]:
    """下载 lkmvip 远程 classifier 全部快照，返回候选标签域名并集。"""
    listing = json.loads(fetch_text(spec["url"]))
    files = sorted(
        item["name"]
        for item in listing
        if isinstance(item, dict)
        and str(item.get("name") or "").startswith("mining_")
        and str(item.get("name") or "").endswith(".csv")
    )
    raw_base = str(spec.get("raw_base") or "").strip()
    include = set(spec.get("include_labels", []))
    include_ext = set(spec.get("include_labels_ext", []))

    def one(name: str) -> str:
        try:
            return fetch_text(raw_base + urllib.parse.quote(name))
        except Exception:  # noqa: BLE001
            return ""

    found: set[str] = set()
    with ThreadPoolExecutor(max_workers=16) as pool:
        for text in pool.map(one, files):
            if text:
                found.update(parse_sspanel_csv(text, include, include_ext))
    return sorted(found), len(files)


def load_registry() -> dict:
    if REGISTRY_FILE.exists():
        try:
            return json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {
        "version": 1,
        "updated_at": "",
        "sources": {},
        "airports": {},
        "whitelist": [],
    }


def save_registry(reg: dict) -> None:
    reg["updated_at"] = now()
    reg["whitelist"] = sorted(
        dom for dom, a in reg["airports"].items() if a.get("status") == "qualified"
    )
    REGISTRY_FILE.write_text(
        json.dumps(reg, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )


def collect_domains(refresh: bool) -> tuple[dict, dict]:
    """抓取所有源，返回 {源名: [域名]} 和 {源名: {fetched_at, domains}}。"""
    registry = load_registry()
    source_domains: dict[str, list[str]] = {}
    source_meta: dict[str, dict] = {}

    selected = os.getenv("COLLECT_SOURCES", "").strip()
    selected_set = set(selected.split(",")) if selected else set(SOURCES.keys())

    for name, spec in SOURCES.items():
        if name not in selected_set:
            continue
        if spec.get("fetched"):
            source_domains[name] = list(spec["domains"])
            source_meta[name] = {"fetched_at": now(), "domains": list(spec["domains"]), "builtin": True}
            continue
        if spec.get("kind") == "sspanel-csv-remote-union":
            prev = registry.get("sources", {}).get(name)
            if prev and not refresh:
                source_domains[name] = list(prev.get("domains", []))
                source_meta[name] = prev
                continue
            try:
                domains, file_count = fetch_remote_sspanel_union(spec)
                source_domains[name] = domains
                source_meta[name] = {
                    "fetched_at": now(), "domains": domains,
                    "kind": spec["kind"], "files": file_count,
                }
            except Exception as exc:  # noqa: BLE001
                print(f"  ! 源 {name} 远程 classifier 读取失败: {exc}")
                if prev:
                    source_domains[name] = list(prev.get("domains", []))
                    source_meta[name] = prev
                else:
                    source_domains[name] = []
                    source_meta[name] = {"fetched_at": now(), "domains": [], "error": str(exc)}
            continue
        if spec.get("kind") == "local-sspanel-csv-union":
            prev = registry.get("sources", {}).get(name)
            try:
                domains, file_count = parse_local_sspanel_csv_union(spec)
                source_domains[name] = domains
                source_meta[name] = {
                    "fetched_at": now(), "domains": domains,
                    "kind": spec["kind"], "files": file_count,
                }
            except Exception as exc:  # noqa: BLE001
                print(f"  ! 源 {name} 读取失败: {exc}")
                if prev:
                    source_domains[name] = list(prev.get("domains", []))
                    source_meta[name] = prev
                else:
                    source_domains[name] = []
                    source_meta[name] = {"fetched_at": now(), "domains": [], "error": str(exc)}
            continue
        if spec.get("kind") == "github-search":
            prev = registry.get("sources", {}).get(name)
            if prev and not refresh:
                source_domains[name] = list(prev.get("domains", []))
                source_meta[name] = prev
                continue
            try:
                domains = fetch_github_search(spec)
                source_domains[name] = domains
                source_meta[name] = {
                    "fetched_at": now(), "domains": domains,
                    "kind": spec["kind"], "query": spec.get("query", ""),
                }
            except Exception as exc:  # noqa: BLE001
                print(f"  ! 源 {name} GitHub 搜索失败: {exc}")
                if prev:
                    source_domains[name] = list(prev.get("domains", []))
                    source_meta[name] = prev
                else:
                    source_domains[name] = []
                    source_meta[name] = {"fetched_at": now(), "domains": [], "error": str(exc)}
            continue
        # 已有抓取记录且不强制刷新 → 跳过
        prev = registry.get("sources", {}).get(name)
        if prev and not refresh:
            source_domains[name] = list(prev.get("domains", []))
            source_meta[name] = prev
            continue
        try:
            if spec["kind"] == "sspanel-csv-latest":
                text = fetch_latest_sspanel_csv(spec["url"])
            else:
                text = fetch_text(spec["url"])
            if spec["kind"] == "airports-json":
                domains = parse_airports_json(text)
            elif spec["kind"] in ("sspanel-csv", "sspanel-csv-latest"):
                include = set(spec.get("include_labels", []))
                include_ext = set(spec.get("include_labels_ext", []))
                domains = parse_sspanel_csv(text, include, include_ext)
            elif spec["kind"] == "markdown-with-code":
                domains = parse_markdown_with_codes(text)
            else:
                domains = parse_markdown_domains(text)
            source_domains[name] = domains
            source_meta[name] = {"fetched_at": now(), "domains": domains,
                                 "kind": spec["kind"],
                                 "csv": _LAST_CSV_NAME}
        except Exception as exc:
            print(f"  ! 源 {name} 抓取失败: {exc}")
            # 失败时用旧记录兜底
            if prev:
                source_domains[name] = list(prev.get("domains", []))
                source_meta[name] = prev
            else:
                source_domains[name] = []
                source_meta[name] = {"fetched_at": now(), "domains": [], "error": str(exc)}

    return source_domains, source_meta


def main() -> int:
    refresh = os.getenv("AIRPORTS_REFRESH", "") == "1"
    if os.getenv("AIRPORTS_RESET", "") == "1" and REGISTRY_FILE.exists():
        REGISTRY_FILE.unlink()
        print("[+] registry 已重置")

    registry = load_registry()
    source_domains, source_meta = collect_domains(refresh)

    # 汇总全部域名 → 归一化 → 与 registry 对比
    all_domains: dict[str, set[str]] = {}
    for name, domains in source_domains.items():
        for dom in domains:
            all_domains.setdefault(dom, set()).add(name)
    registry["sources"] = source_meta

    airports = registry["airports"]
    new_domains = [d for d in all_domains if d not in airports]
    known = [d for d in all_domains if d in airports]
    stale = [d for d in airports if d not in all_domains]

    print(f"[+] 聚合: {len(all_domains)} 域名 | 新增 {len(new_domains)} | "
          f"已知 {len(known)} | 源中消失 {len(stale)}")

    # 新增域名登记
    for dom in new_domains:
        airports[dom] = {
            "name": dom,
            "base": f"https://{dom}",
            "sources": sorted(all_domains[dom]),
            "first_seen": now(),
            "last_scanned": "",
            "status": "pending",
        }
    # SSPanel Mining 分类标签参考（不覆盖既有状态）
    for dom, label in _SSPANEL_LABELS.items():
        if dom in airports:
            airports[dom]["sspanel_mining_label"] = label
    # 邀请码参考（从注册链接提取）
    for dom, code in _INVITE_CODES.items():
        if dom in airports and not airports[dom].get("invite_code"):
            airports[dom]["invite_code"] = code
    # 已知域名补充来源
    for dom in known:
        airports[dom]["sources"] = sorted(
            set(airports[dom].get("sources", [])) | all_domains[dom]
        )

    # 扫描队列：白名单优先 → 当前源里的新增/失败 → 源中消失但历史已知的 pending/failed/qualified
    whitelist = set(registry.get("whitelist", []))
    # 只出现在历史 classifier 并集里的站点（最新 CSV 里没有）排在最后，
    # 优先扫描本轮 collector 新发现 + 推荐站来源。
    union_only = {
        dom for dom, srcs in all_domains.items()
        if srcs == {"local-classifier-union"}
    }
    queue: list[str] = []
    for dom in sorted(whitelist):
        if dom in airports:
            queue.append(dom)
    for dom in sorted(all_domains):
        if dom in queue or dom in union_only:
            continue
        a = airports[dom]
        if a.get("status") in ("pending", "failed"):
            queue.append(dom)
    for dom in sorted(union_only):
        if dom in queue:
            continue
        a = airports[dom]
        if a.get("status") in ("pending", "failed"):
            queue.append(dom)
    for dom in sorted(airports):
        if dom in queue:
            continue
        if airports[dom].get("status") in ("pending", "failed", "qualified"):
            queue.append(dom)
    # 去重保序；可选上限（默认 0 = 全部）
    queue = list(dict.fromkeys(queue))
    max_queue = int(os.getenv("SCAN_MAX_QUEUE", "0") or 0)
    if max_queue > 0:
        queue = queue[:max_queue]
    print(f"[+] 扫描队列: {len(queue)} 个机场 "
          f"({sum(1 for d in queue if d in whitelist)} 白名单优先)")

    # 单个机场硬超时（探测+注册+邮箱验证码+拉节点），要大于 EMAIL_CODE_TIMEOUT
    PER_AIRPORT_TIMEOUT = int(os.getenv("SCAN_PER_AIRPORT_TIMEOUT", "150"))
    CONCURRENCY = int(os.getenv("SCAN_CONCURRENCY", "8"))

    def _scan_task(dom: str) -> dict:
        """并发任务：单个机场扫描（含线程超时，异常不外抛）。"""
        import threading

        result_box: dict = {}
        error_box: list = []

        def _inner():
            try:
                a = airports[dom]
                result_box.update(
                    scan.scan_one({
                        "name": a.get("name", dom),
                        "base": a["base"],
                        "invite_code": a.get("invite_code", ""),
                    })
                )
            except Exception as exc:  # noqa: BLE001
                error_box.append(str(exc))

        worker = threading.Thread(target=_inner, daemon=True)
        worker.start()
        worker.join(timeout=PER_AIRPORT_TIMEOUT)
        if worker.is_alive():
            error_box.append(f"timeout>{PER_AIRPORT_TIMEOUT}s")
        return {"result": result_box, "error": error_box[0] if error_box else None}

    scan.SCAN_ONLY_PROBE = os.getenv("SCAN_ONLY_PROBE", "") == "1"
    ok = 0

    if CONCURRENCY > 1 and len(queue) > 1:
        from concurrent.futures import ThreadPoolExecutor, as_completed

        with ThreadPoolExecutor(max_workers=CONCURRENCY) as pool:
            futures = {pool.submit(_scan_task, dom): dom for dom in queue}
            for future in as_completed(futures):
                dom = futures[future]
                a = airports[dom]
                print(f"--- {dom} [{a.get('status')}] ---")
                outcome = future.result()
                if outcome["error"]:
                    print(f"  ! {outcome['error']}")
                    a["status"] = "failed"
                    a["note"] = f"异常: {outcome['error']}"
                    save_registry(registry)
                    continue
                result = outcome["result"]
                a["last_scanned"] = now()
                a["probe"] = result.get("probe")
                a["probe_note"] = result.get("probe_note", "")
                links = result.get("links") or []
                a["node_count"] = result.get("node_count")
                a["link_count"] = result.get("link_count")
                a["protocols"] = result.get("protocols")
                if result.get("registered"):
                    a["registered"] = True
                    a["email_domain"] = result.get("email_domain")
                a["email_provider"] = result.get("email_provider")
                if result.get("plan"):
                    a["plan"] = result["plan"]
                if links:
                    a["status"] = "qualified"
                    a["note"] = result.get("note", "")
                    ok += 1
                elif result.get("probe"):
                    a["status"] = "failed"
                    a["note"] = result.get("note") or "SSPanel 但注册/登录/节点失败"
                else:
                    a["status"] = "excluded"
                    a["note"] = result.get("note") or "非 SSPanel vue 版"
                # 保存明细（仅 qualified 写 probe.json，排除/失败信息在 registry 足够）
                if a["status"] == "qualified":
                    probe_file = scan.NODES_DIR / f"scan_{scan._slug(a['name'])}.probe.json"
                    probe_file.write_text(
                        json.dumps({k: v for k, v in result.items() if k != "links"},
                                   ensure_ascii=False, indent=1) + "\n",
                        encoding="utf-8",
                    )
                    scan.save_subscription(
                        scan.NODES_DIR / f"scan_{scan._slug(a['name'])}_nodes.txt", links
                    )
                save_registry(registry)
    else:
        for dom in queue:
            a = airports[dom]
            print(f"--- {dom} [{a.get('status')}] ---")
            outcome = _scan_task(dom)
            if outcome["error"]:
                print(f"  ! {outcome['error']}")
                a["status"] = "failed"
                a["note"] = f"异常: {outcome['error']}"
                save_registry(registry)
                continue
            result = outcome["result"]
            a["last_scanned"] = now()
            a["probe"] = result.get("probe")
            a["probe_note"] = result.get("probe_note", "")
            links = result.get("links") or []
            a["node_count"] = result.get("node_count")
            a["link_count"] = result.get("link_count")
            a["protocols"] = result.get("protocols")
            if result.get("registered"):
                a["registered"] = True
                a["email_domain"] = result.get("email_domain")
                a["email_provider"] = result.get("email_provider")
            if result.get("plan"):
                a["plan"] = result["plan"]
            if links:
                a["status"] = "qualified"
                a["note"] = result.get("note", "")
                ok += 1
            elif result.get("probe"):
                a["status"] = "failed"
                a["note"] = result.get("note") or "SSPanel 但注册/登录/节点失败"
            else:
                a["status"] = "excluded"
                a["note"] = result.get("note") or "非 SSPanel vue 版"
            if a["status"] == "qualified":
                probe_file = scan.NODES_DIR / f"scan_{scan._slug(a['name'])}.probe.json"
                probe_file.write_text(
                    json.dumps({k: v for k, v in result.items() if k != "links"},
                               ensure_ascii=False, indent=1) + "\n",
                    encoding="utf-8",
                )
                scan.save_subscription(
                    scan.NODES_DIR / f"scan_{scan._slug(a['name'])}_nodes.txt", links
                )
            save_registry(registry)

    save_registry(registry)
    print(f"[+] 完成: 白名单 {len(registry['whitelist'])} 个 | 本次新增合格 {ok} 个")
    print(f"[+] registry: {REGISTRY_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
