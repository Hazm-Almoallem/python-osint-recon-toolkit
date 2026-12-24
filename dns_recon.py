#!/usr/bin/env python3
"""
dns_recon.py — استطلاع DNS واستخراج نطاقات فرعية (OSINT).

يدعم:
- استعلامات A / AAAA / MX / TXT / NS عبر dnspython (اختياري عبر الشبكة)
- استخراج النطاقات الفرعية من استجابة crt.sh (Certificate Transparency)
- تنقية وتوحيد النتائج ومطابقتها للنطاق الأصلي (apex)

أمثلة:
    python dns_recon.py example.com
    python dns_recon.py example.com --crt --json
"""

import argparse
import json
import re
import socket
import sys
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Set

try:
    import dns.resolver  # type: ignore
    _HAS_DNS = True
except ImportError:
    _HAS_DNS = False

DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$")
DEFAULT_TYPES = ("A", "AAAA", "MX", "TXT", "NS")


def normalize_domain(value: str) -> str:
    """تنظيف المدخل: إزالة المخطط/المسار/المنفذ، وتوحيد حالة الأحرف."""
    text = (value or "").strip()
    if "://" in text:
        text = urllib.parse.urlparse(text).hostname or ""
    else:
        text = text.split("/", 1)[0]
        if ":" in text and text.count(":") == 1:
            text = text.split(":", 1)[0]
    return text.strip().strip(".").lower()


def is_subdomain_of(host: str, apex: str) -> bool:
    h = (host or "").strip().lower().lstrip("*.")
    a = normalize_domain(apex)
    if not h or not a:
        return False
    return h == a or h.endswith("." + a)


def extract_hostnames_from_crtsh_json(payload: str, apex: str) -> List[str]:
    """استخراج أسماء النطاقات الفريدة من استجابة JSON الخاصة بـ crt.sh."""
    try:
        data = json.loads(payload or "[]")
    except json.JSONDecodeError:
        return []

    apex = normalize_domain(apex)
    found: Set[str] = set()
    for entry in data if isinstance(data, list) else []:
        if not isinstance(entry, dict):
            continue
        raw_names = str(entry.get("name_value", ""))
        for line in raw_names.splitlines():
            candidate = line.strip().lower().lstrip("*.")
            if candidate and is_subdomain_of(candidate, apex):
                found.add(candidate)
    return sorted(found)


def query_dns(domain: str, record_types=DEFAULT_TYPES,
              timeout: float = 5.0) -> Dict[str, List[str]]:
    """استعلام سجلات DNS عبر dnspython إن كانت مثبتة."""
    domain = normalize_domain(domain)
    results: Dict[str, List[str]] = {}
    if not _HAS_DNS:
        return {"_error": ["dnspython غير مثبت؛ ثبّته بـ: pip install dnspython"]}

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            values: List[str] = []
            for ans in answers:
                values.append(str(ans).strip().strip('"'))
            results[rtype] = sorted(set(values))
        except Exception as exc:  # noqa: BLE001 — جمع أخطاء DNS باختلاف أنواعها
            results[rtype] = [f"[error] {type(exc).__name__}"]
    return results


def query_crtsh(domain: str, timeout: float = 8.0) -> str:
    """جلب JSON من crt.sh لنطاق معين."""
    apex = normalize_domain(domain)
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(apex)}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "osint-recon-toolkit/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="dns_recon.py",
        description="استطلاع DNS واستخراج نطاقات فرعية (OSINT).",
    )
    parser.add_argument("domain", help="النطاق المستهدف (مثال: example.com)")
    parser.add_argument("--types", default=",".join(DEFAULT_TYPES),
                        help="أنواع السجلات مفصولة بفواصل (افتراضي: A,AAAA,MX,TXT,NS)")
    parser.add_argument("--crt", action="store_true",
                        help="جلب النطاقات الفرعية من crt.sh (يتطلب إنترنت)")
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="مهلة الطلبات بالثواني (افتراضي: 5.0)")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    apex = normalize_domain(args.domain)
    if not apex or not DOMAIN_RE.match(apex):
        print(f"[!] نطاق غير صالح: {args.domain}")
        sys.exit(1)

    record_types = tuple(t.strip().upper() for t in args.types.split(",") if t.strip())
    report: Dict[str, Any] = {
        "domain": apex,
        "records": query_dns(apex, record_types, timeout=args.timeout),
    }

    if args.crt:
        try:
            raw_crt = query_crtsh(apex, timeout=args.timeout)
            report["subdomains_crtsh"] = extract_hostnames_from_crtsh_json(raw_crt, apex)
        except Exception as exc:  # noqa: BLE001
            report["subdomains_crtsh"] = [f"[error] {type(exc).__name__}: {exc}"]

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"[*] النطاق: {apex}")
        for rtype, vals in report["records"].items():
            print(f"\n[*] {rtype}:")
            for v in vals:
                print(f"    {v}")
        if "subdomains_crtsh" in report:
            subs = report["subdomains_crtsh"]
            print(f"\n[*] نطاقات فرعية (crt.sh) — {len(subs)}:")
            for s in subs:
                print(f"    {s}")


if __name__ == "__main__":
    main()