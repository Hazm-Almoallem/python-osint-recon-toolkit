#!/usr/bin/env python3
"""
dork_builder.py — مولّد Google Dorks آمن وجاهز للاستخدام في OSINT الأخلاقي.

ينشئ استعلامات بحث متقدمة (site:, filetype:, inurl:, intitle:...) حول نطاق
تملكه أو لديك إذن صريح بفحصه. لا ينفّذ أي طلب شبكة بنفسه.

الفئات المتاحة: files, admin, config, errors, cameras, directories, login

أمثلة:
    python dork_builder.py example.com
    python dork_builder.py example.com --categories files,admin --format md
    python dork_builder.py example.com --extra-keyword "password" --format json
"""

import argparse
import json
import re
import sys
from typing import Dict, List, Optional, Sequence

DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$")

DORK_TEMPLATES: Dict[str, List[str]] = {
    "files": [
        "site:{domain} filetype:pdf",
        "site:{domain} filetype:xls OR filetype:xlsx",
        "site:{domain} filetype:doc OR filetype:docx",
        "site:{domain} filetype:sql OR filetype:db",
        "site:{domain} filetype:log OR filetype:env",
        "site:{domain} ext:bak OR ext:old OR ext:backup",
    ],
    "admin": [
        "site:{domain} inurl:admin",
        "site:{domain} inurl:panel OR inurl:dashboard",
        "site:{domain} intitle:\"admin\" OR intitle:\"dashboard\"",
        "site:{domain} inurl:login OR inurl:signin",
    ],
    "config": [
        "site:{domain} inurl:.git",
        "site:{domain} inurl:.env",
        "site:{domain} intitle:\"index of\" \"wp-config\"",
        "site:{domain} inurl:docker-compose.yml",
    ],
    "errors": [
        "site:{domain} intitle:\"index of /\"",
        "site:{domain} \"sql syntax\" OR \"Warning: mysql\"",
        "site:{domain} \"Stack trace\" OR \"Fatal error\"",
    ],
    "cameras": [
        "site:{domain} inurl:view/view.shtml",
        "site:{domain} intitle:\"webcamXP\" OR intitle:\"Network Camera\"",
        "site:{domain} inurl:axis-cgi",
    ],
    "directories": [
        "site:{domain} intitle:\"index of /\"",
        "site:{domain} inurl:backup/",
        "site:{domain} inurl:uploads/",
    ],
    "login": [
        "site:{domain} intitle:\"login\" OR intitle:\"sign in\"",
        "site:{domain} inurl:wp-login.php",
        "site:{domain} inurl:phpmyadmin",
    ],
}


def validate_domain(domain: str) -> str:
    d = (domain or "").strip().lower().lstrip("*.")
    if not DOMAIN_RE.match(d):
        raise ValueError(f"نطاق غير صالح: {domain}")
    return d


def build_dorks(domain: str, categories: Optional[Sequence[str]] = None,
                extra_keywords: Optional[Sequence[str]] = None) -> List[str]:
    """بناء قائمة Dorks بدون تكرار."""
    apex = validate_domain(domain)
    selected = list(categories) if categories else list(DORK_TEMPLATES.keys())

    unknown = [c for c in selected if c not in DORK_TEMPLATES]
    if unknown:
        raise ValueError(f"فئة غير معروفة: {', '.join(unknown)}")

    dorks: List[str] = []
    seen = set()

    for cat in selected:
        for tpl in DORK_TEMPLATES[cat]:
            q = tpl.format(domain=apex)
            if extra_keywords:
                for kw in extra_keywords:
                    kw = kw.strip()
                    if kw:
                        q += f" {kw}"
            if q not in seen:
                seen.add(q)
                dorks.append(q)

    return dorks


def format_dorks(dorks: Sequence[str], fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps(list(dorks), indent=2, ensure_ascii=False)
    if fmt == "md":
        lines = ["| # | Dork |", "|---|---|"]
        for i, d in enumerate(dorks, 1):
            lines.append(f"| {i} | `{d}` |")
        return "\n".join(lines)
    return "\n".join(dorks)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="dork_builder.py",
        description="توليد Google Dorks حول نطاق تملكه أو لديك إذن بفحصه.",
    )
    parser.add_argument("domain", help="النطاق المستهدف (مثال: example.com)")
    parser.add_argument("--categories",
                        help="فئات مفصولة بفواصل (افتراضي: الكل) — "
                             "files,admin,config,errors,cameras,directories,login")
    parser.add_argument("--extra-keyword", action="append", default=[],
                        help="كلمة مفتاحية إضافية تُضاف لكل Dork (يمكن تكرارها)")
    parser.add_argument("--format", choices=["text", "md", "json"], default="text",
                        help="صيغة الإخراج (افتراضي: text)")
    args = parser.parse_args()

    categories = [c.strip() for c in args.categories.split(",")] if args.categories else None

    try:
        dorks = build_dorks(args.domain, categories, args.extra_keyword)
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(1)

    print(format_dorks(dorks, args.format))


if __name__ == "__main__":
    main()