#!/usr/bin/env python3
"""
username_checker.py — التحقق من وجود اسم مستخدم على منصات عامة (نهج OSINT مبسّط).

يعتمد على استدعاء صفحات الملفات العامة للمستخدم (بدون تجاوز مصادقة أو تخمين
كلمات مرور). يراعي مهلة الطلبات وعدد الخيوط لتفادي إزعاج المنصات.

أمثلة:
    python username_checker.py hazm
    python username_checker.py hazm --platforms github,gitlab,pypi
    python username_checker.py hazm --json
"""

import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,38}$")


@dataclass(frozen=True)
class Platform:
    name: str
    url_template: str
    body_must_contain: Optional[str] = None


PLATFORMS: Dict[str, Platform] = {
    "github": Platform("github", "https://github.com/{u}"),
    "gitlab": Platform("gitlab", "https://gitlab.com/{u}"),
    "pypi": Platform("pypi", "https://pypi.org/user/{u}/"),
    "npm": Platform("npm", "https://www.npmjs.com/~{u}"),
    "medium": Platform("medium", "https://medium.com/@{u}"),
    "keybase": Platform("keybase", "https://keybase.io/{u}"),
    "dockerhub": Platform("dockerhub", "https://hub.docker.com/u/{u}"),
    "hackernews": Platform("hackernews", "https://news.ycombinator.com/user?id={u}",
                           body_must_contain="karma"),
    "reddit": Platform("reddit", "https://www.reddit.com/user/{u}/about.json"),
}


def validate_username(username: str) -> str:
    u = (username or "").strip()
    if not USERNAME_RE.match(u):
        raise ValueError(
            "اسم مستخدم غير صالح (مسموح: حروف/أرقام/._- وبطول 1-39 ويبدأ بحرف أو رقم)."
        )
    return u


def evaluate_status(platform: Platform, status_code: int, body: str = "") -> str:
    """تفسير استجابة HTTP إلى نتيجة موحّدة."""
    if status_code == 200:
        if platform.body_must_contain and platform.body_must_contain.lower() not in (body or "").lower():
            return "not_found"
        return "found"
    if status_code == 404:
        return "not_found"
    if status_code == 429:
        return "rate_limited"
    if status_code in (401, 403):
        return "blocked"
    return "unknown"


def _probe(platform: Platform, username: str, timeout: float) -> Dict[str, Any]:
    url = platform.url_template.format(u=username)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "osint-recon-toolkit/1.0 (educational)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = resp.getcode()
            body = resp.read(4096).decode("utf-8", errors="ignore")
            status = evaluate_status(platform, code, body)
    except urllib.error.HTTPError as exc:
        status = evaluate_status(platform, exc.code, "")
    except Exception as exc:  # noqa: BLE001 — أخطاء الشبكة المتوقعة
        return {"platform": platform.name, "url": url, "status": "error",
                "detail": f"{type(exc).__name__}"}

    return {"platform": platform.name, "url": url, "status": status}


def check_username(username: str, timeout: float = 5.0, workers: int = 6,
                   platforms: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
    u = validate_username(username)
    names = list(platforms) if platforms else list(PLATFORMS.keys())
    unknown = [n for n in names if n not in PLATFORMS]
    if unknown:
        raise ValueError(f"منصة غير معروفة: {', '.join(unknown)}")

    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futures = {ex.submit(_probe, PLATFORMS[n], u, timeout): n for n in names}
        for fut in as_completed(futures):
            results.append(fut.result())

    order = {n: i for i, n in enumerate(names)}
    results.sort(key=lambda r: order.get(r["platform"], 999))
    return results


def summarize(results: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    summary: Dict[str, int] = {}
    for r in results:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="username_checker.py",
        description="فحص وجود اسم مستخدم على منصات عامة (OSINT مبسّط).",
    )
    parser.add_argument("username", help="اسم المستخدم المراد فحصه")
    parser.add_argument("--platforms",
                        help="قائمة منصات مفصولة بفواصل (افتراضي: الكل)")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="مهلة كل طلب بالثواني (افتراضي: 5.0)")
    parser.add_argument("--workers", type=int, default=6,
                        help="عدد الخيوط المتوازية (افتراضي: 6)")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    platform_names = (
        [p.strip().lower() for p in args.platforms.split(",") if p.strip()]
        if args.platforms else None
    )

    try:
        results = check_username(args.username, args.timeout, args.workers, platform_names)
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    if args.json:
        print(json.dumps({
            "username": args.username,
            "results": results,
            "summary": summarize(results),
        }, indent=2, ensure_ascii=False))
    else:
        print(f"[*] اسم المستخدم: {args.username}")
        for r in results:
            icon = {
                "found": "✅",
                "not_found": "❌",
                "rate_limited": "⏳",
                "blocked": "🚫",
                "unknown": "❓",
                "error": "⚠️",
            }.get(r["status"], "?")
            print(f"    {icon} {r['platform']:11s} -> {r['status']}")
        print(f"[*] الملخص: {summarize(results)}")


if __name__ == "__main__":
    main()