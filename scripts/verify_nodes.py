#!/usr/bin/env python3
"""Verify every qualified node file with sing-box and keep only working links."""
from __future__ import annotations

import base64
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fetch_node_common import encode_subscription  # noqa: E402
from _repo_paths import NODES_DIR  # noqa: E402
from _singbox_verify import verify_links  # noqa: E402

REGISTRY_FILE = NODES_DIR / "airport_registry.json"


def read_links(path: Path) -> list[str]:
    raw = path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw:
        return []
    try:
        text = base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        text = raw
    return [line.strip() for line in text.splitlines() if line.strip()]


def main() -> int:
    if not REGISTRY_FILE.exists():
        print("registry not found:", REGISTRY_FILE)
        return 0
    registry = json.loads(REGISTRY_FILE.read_text(encoding="utf-8"))
    airports = registry.get("airports", {})
    whitelist = registry.get("whitelist", [])
    total_usable = 0
    total_all = 0
    report = []
    for domain in whitelist:
        airport = airports.get(domain) or {}
        slug = "".join(c if c.isalnum() else "_" for c in (airport.get("name") or domain))
        slug = slug.strip("_").lower()
        node_file = NODES_DIR / f"scan_{slug}_nodes.txt"
        if not node_file.exists():
            print(f"  ! {domain}: node file missing")
            continue
        links = read_links(node_file)
        working = verify_links(links, timeout=int(os_env("VERIFY_TIMEOUT", "20")),
                               workers=int(os_env("VERIFY_WORKERS", "10")))
        node_file.write_text(encode_subscription(working) + "\n", encoding="utf-8")
        airport["usable_link_count"] = len(working)
        airport["link_count"] = len(working)
        airport["verified_total"] = len(links)
        airport["verified_at"] = datetime.now(timezone.utc).isoformat()
        airport["verified_protocols"] = dict(
            Counter(link.split("://", 1)[0] for link in working)
        )
        airports[domain] = airport
        total_usable += len(working)
        total_all += len(links)
        print(f"  {domain}: {len(working)}/{len(links)} usable")
        report.append({
            "domain": domain, "total": len(links), "usable": len(working),
            "protocols": airport["verified_protocols"],
        })
    REGISTRY_FILE.write_text(
        json.dumps(registry, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
    )
    (NODES_DIR / "verify_report.json").write_text(
        json.dumps({
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "total": total_all, "usable": total_usable, "sites": report,
        }, ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8",
    )
    print(f"[+] node verification: {total_usable}/{total_all} usable")
    return 0


def os_env(name: str, default: str) -> str:
    import os

    return os.environ.get(name, default)


if __name__ == "__main__":
    raise SystemExit(main())
