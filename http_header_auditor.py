#!/usr/bin/env python3
"""
http_header_auditor.py — تدقيق ترويسات الأمان في HTTP وشهادات TLS.

يعمل بطريقتين:
1) تدقيق ملف ترويسات محفوظ مسبقاً (--headers-file) — يعمل دون إنترنت تماماً
2) جلب الترويسات من هدفك/نطاقك عبر الشبكة (يتطلب إنترنت) + فحص TLS (--tls)

يفحص: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
Permissions-Policy، ويكشف ترويسات تسريب المعلومات (Server, X-Powered-By...).

أمثلة:
    python http_header_auditor.py https://example.com
    python http_header_auditor.py --headers-file headers.txt --json
    python http_header_auditor.py https://example.com --tls
"""

import argparse
import json
import re
import socket
import ssl
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

INFO_LEAK_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
)


def parse_raw_headers(raw: str) -> Dict[str, str]:
    """تحويل نص ترويسات (مثل مخرجات curl -I) إلى قاموس بمفاتيح صغيرة."""
    headers: Dict[str, str] = {}
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line or line.upper().startswith("HTTP/"):
            continue
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key:
            headers[key] = (headers[key] + ", " + val) if key in headers else val
    return headers


def audit_headers(headers: Dict[str, str]) -> Dict[str, Any]:
    """تقييم ترويسات الأمان وإرجاع درجة + ملاحظات."""
    norm = {k.lower(): str(v) for k, v in (headers or {}).items()}
    findings: List[Dict[str, str]] = []
    score = 0
    max_score = 0

    def add(name: str, status: str, weight: int, note: str) -> None:
        nonlocal score, max_score
        max_score += weight
        if status == "ok":
            score += weight
        findings.append({"header": name, "status": status, "note": note})

    # HSTS
    hsts = norm.get("strict-transport-security")
    if not hsts:
        add("Strict-Transport-Security", "missing", 2, "غائب (يجب تفعيل HSTS).")
    elif re.search(r"max-age=0\b", hsts):
        add("Strict-Transport-Security", "weak", 2, "max-age=0 غير فعّال.")
    else:
        add("Strict-Transport-Security", "ok", 2, hsts)

    # CSP
    csp = norm.get("content-security-policy")
    if not csp:
        add("Content-Security-Policy", "missing", 2, "غائب (CSP يقلل XSS).")
    elif "unsafe-inline" in csp and "default-src" not in csp:
        add("Content-Security-Policy", "weak", 2, "يحتوي unsafe-inline دون default-src.")
    else:
        add("Content-Security-Policy", "ok", 2, "موجود.")

    # X-Frame-Options
    xfo = (norm.get("x-frame-options") or "").lower()
    if xfo in ("deny", "sameorigin"):
        add("X-Frame-Options", "ok", 1, xfo.upper())
    elif not xfo:
        add("X-Frame-Options", "missing", 1, "غائب (خطر Clickjacking).")
    else:
        add("X-Frame-Options", "weak", 1, xfo)

    # X-Content-Type-Options
    xcto = (norm.get("x-content-type-options") or "").lower()
    if xcto == "nosniff":
        add("X-Content-Type-Options", "ok", 1, "nosniff")
    elif not xcto:
        add("X-Content-Type-Options", "missing", 1, "غائب (MIME sniffing).")
    else:
        add("X-Content-Type-Options", "weak", 1, xcto)

    # Referrer-Policy
    rp = (norm.get("referrer-policy") or "").lower()
    if not rp:
        add("Referrer-Policy", "missing", 1, "غائب.")
    elif rp in ("unsafe-url", "no-referrer-when-downgrade"):
        add("Referrer-Policy", "weak", 1, rp)
    else:
        add("Referrer-Policy", "ok", 1, rp)

    # Permissions-Policy (اختياري — وزن 1)
    pp = norm.get("permissions-policy")
    if pp:
        add("Permissions-Policy", "ok", 1, "موجود.")
    else:
        add("Permissions-Policy", "missing", 1, "غائب (اختياري لكن مستحسن).")

    leaks = [h for h in INFO_LEAK_HEADERS if h in norm]
    leak_details = {h: norm[h] for h in leaks}

    return {
        "score": score,
        "max_score": max_score,
        "percentage": round((score / max_score) * 100, 1) if max_score else 0.0,
        "findings": findings,
        "info_leaks": leak_details,
    }


def fetch_headers(url: str, timeout: float = 8.0) -> Dict[str, str]:
    """جلب ترويسات الاستجابة لرابط معين (GET مع قراءة الترويسات فقط)."""
    req = urllib.request.Request(url, headers={"User-Agent": "osint-recon-toolkit/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return {k.lower(): v for k, v in resp.headers.items()}


def inspect_tls(host: str, port: int = 443, timeout: float = 5.0) -> Dict[str, Any]:
    """قراءة معلومات شهادة TLS لنطاق (subject, issuer, expiry)."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert() or {}

    not_after = cert.get("notAfter", "")
    days_left: Optional[int] = None
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_left = (expiry - datetime.now(timezone.utc)).days
        except ValueError:
            days_left = None

    def _flatten(name_tuple) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for rdn in name_tuple or ():
            for k, v in rdn:
                out[k] = v
        return out

    return {
        "subject": _flatten(cert.get("subject", ())),
        "issuer": _flatten(cert.get("issuer", ())),
        "not_before": cert.get("notBefore", ""),
        "not_after": not_after,
        "days_left": days_left,
        "san": [v for _, v in cert.get("subjectAltName", ())] if cert else [],
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="http_header_auditor.py",
        description="تدقيق ترويسات الأمان في HTTP + شهادة TLS.",
    )
    parser.add_argument("url", nargs="?",
                        help="رابط الهدف (مثال: https://example.com)")
    parser.add_argument("--headers-file", type=Path,
                        help="ملف يحتوي ترويسات محفوظة (بدون إنترنت)")
    parser.add_argument("--tls", action="store_true",
                        help="فحص شهادة TLS للهدف (يتطلب إنترنت)")
    parser.add_argument("--timeout", type=float, default=8.0,
                        help="مهلة الطلبات بالثواني (افتراضي: 8.0)")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    headers: Dict[str, str] = {}
    report: Dict[str, Any] = {}

    if args.headers_file:
        if not args.headers_file.is_file():
            print(f"[!] الملف غير موجود: {args.headers_file}")
            sys.exit(1)
        headers = parse_raw_headers(
            args.headers_file.read_text(encoding="utf-8", errors="ignore")
        )
        report["source"] = f"file:{args.headers_file}"
    elif args.url:
        try:
            headers = fetch_headers(args.url, timeout=args.timeout)
        except Exception as exc:  # noqa: BLE001
            print(f"[!] فشل جلب الترويسات: {exc}")
            sys.exit(1)
        report["source"] = args.url
    else:
        parser.error("أدخل رابطاً أو استخدم --headers-file.")

    report["audit"] = audit_headers(headers)

    if args.tls and args.url:
        from urllib.parse import urlparse
        host = urlparse(args.url).hostname
        if host:
            try:
                report["tls"] = inspect_tls(host, timeout=min(args.timeout, 5.0))
            except Exception as exc:  # noqa: BLE001
                report["tls"] = {"error": f"{type(exc).__name__}: {exc}"}

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        audit = report["audit"]
        print(f"[*] المصدر: {report['source']}")
        print(f"[*] النتيجة: {audit['score']}/{audit['max_score']} "
              f"({audit['percentage']}%)")
        for f in audit["findings"]:
            icon = "✅" if f["status"] == "ok" else ("⚠️" if f["status"] == "weak" else "❌")
            print(f"    {icon} {f['header']}: {f['note']}")
        if audit["info_leaks"]:
            print("[*] ترويسات تسريب معلومات:")
            for k, v in audit["info_leaks"].items():
                print(f"    - {k}: {v}")
        if "tls" in report:
            print("\n[*] TLS:")
            for k, v in report["tls"].items():
                print(f"    {k}: {v}")


if __name__ == "__main__":
    main()