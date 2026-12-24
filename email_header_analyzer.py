#!/usr/bin/env python3
"""
email_header_analyzer.py — تحليل إرشادي لترويسات البريد الإلكتروني (.eml أو نص خام).

يستخرج:
- المرسل/المستلم/Reply-To/Return-Path والوقت و Message-ID
- سلسلة Received: عدد القفزات (hops) وعناوين IP الظاهرة
- نتائج المصادقة SPF / DKIM / DMARC إن وُجدت في الترويسات
- درجة خطر إرشادية ومؤشرات مشبوهة (اختلاف النطاق، فشل SPF/DKIM/DMARC، غياب Message-ID...)

أمثلة:
    python email_header_analyzer.py suspicious.eml
    python email_header_analyzer.py headers.txt --json
"""

import argparse
import email
import email.policy
import ipaddress
import json
import re
import sys
from email.utils import parseaddr
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z0-9_-]+)", re.IGNORECASE)


def _valid_ips(text: str) -> List[str]:
    found: Set[str] = set()
    for candidate in IP_RE.findall(text or ""):
        try:
            ipaddress.ip_address(candidate)
            found.add(candidate)
        except ValueError:
            continue
    return sorted(found)


def _domain_of(addr: str) -> str:
    _, email_addr = parseaddr(addr or "")
    if "@" not in email_addr:
        return ""
    return email_addr.rsplit("@", 1)[-1].strip().lower()


def analyze_headers(raw_text: str) -> Dict[str, Any]:
    """تحليل ترويسات بريد خام وإرجاع تقرير منظّم."""
    msg = email.parser.Parser(policy=email.policy.default).parsestr(raw_text or "")

    from_hdr = str(msg.get("From", "") or "")
    reply_to = str(msg.get("Reply-To", "") or "")
    return_path = str(msg.get("Return-Path", "") or "")
    subject = str(msg.get("Subject", "") or "")
    message_id = str(msg.get("Message-ID", "") or "")
    date_hdr = str(msg.get("Date", "") or "")

    received_list = msg.get_all("Received", []) or []
    received_text = "\n".join(str(r) for r in received_list)

    auth_text = "\n".join(
        str(msg.get(h, "") or "")
        for h in ("Authentication-Results", "ARC-Authentication-Results", "Received-SPF")
    )
    auth_hits: Dict[str, List[str]] = {}
    for mech, result in AUTH_RE.findall(auth_text):
        auth_hits.setdefault(mech.lower(), []).append(result.lower())

    from_domain = _domain_of(from_hdr)
    reply_domain = _domain_of(reply_to)
    rp_domain = _domain_of(return_path)

    indicators: List[str] = []
    risk = 0

    if reply_to and from_domain and reply_domain and reply_domain != from_domain:
        risk += 3
        indicators.append(
            f"نطاق Reply-To ({reply_domain}) يختلف عن نطاق المرسل ({from_domain})."
        )

    if return_path and from_domain and rp_domain and rp_domain != from_domain:
        risk += 2
        indicators.append(
            f"نطاق Return-Path ({rp_domain}) يختلف عن نطاق المرسل ({from_domain})."
        )

    for mech in ("spf", "dkim", "dmarc"):
        results = auth_hits.get(mech, [])
        if any(r in ("fail", "softfail", "temperror", "permerror") for r in results):
            risk += 2
            indicators.append(f"فشل/خطأ في مصادقة {mech.upper()}: {', '.join(results)}.")
        elif any(r == "none" for r in results):
            risk += 1
            indicators.append(f"مصادقة {mech.upper()} غير مفعّلة (none).")

    if not message_id:
        risk += 1
        indicators.append("ترويسة Message-ID غائبة.")

    if not received_list:
        risk += 1
        indicators.append("لا توجد ترويسات Received (قد تكون الترويسات مبتورة).")

    if risk >= 6:
        verdict = "خطير (احتمال تزييف/تصيّد مرتفع)"
    elif risk >= 3:
        verdict = "مشبوه (يستدعي التحقق)"
    else:
        verdict = "منخفض الخطورة"

    return {
        "from": from_hdr,
        "reply_to": reply_to,
        "return_path": return_path,
        "from_domain": from_domain,
        "reply_to_domain": reply_domain,
        "subject": subject,
        "date": date_hdr,
        "message_id": message_id,
        "received_count": len(received_list),
        "received_ips": _valid_ips(received_text),
        "auth_results": auth_hits,
        "risk_score": risk,
        "verdict": verdict,
        "indicators": indicators,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="email_header_analyzer.py",
        description="تحليل إرشادي لترويسات البريد الإلكتروني.",
    )
    parser.add_argument("file", type=Path, help="ملف البريد (.eml) أو نص الترويسات")
    parser.add_argument("--json", action="store_true", help="إخراج JSON")
    args = parser.parse_args()

    if not args.file.is_file():
        print(f"[!] الملف غير موجود: {args.file}")
        sys.exit(1)

    raw = args.file.read_text(encoding="utf-8", errors="ignore")
    result = analyze_headers(raw)

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(f"[*] From       : {result['from']}")
        print(f"[*] Reply-To   : {result['reply_to'] or '-'}")
        print(f"[*] Return-Path: {result['return_path'] or '-'}")
        print(f"[*] Subject    : {result['subject']}")
        print(f"[*] Date       : {result['date']}")
        print(f"[*] Message-ID : {result['message_id'] or '-'}")
        print(f"[*] Received   : {result['received_count']} hop(s)")
        print(f"[*] IPs        : {', '.join(result['received_ips']) or '-'}")
        print(f"[*] Auth       : {result['auth_results'] or '-'}")
        print(f"[*] Risk       : {result['risk_score']} -> {result['verdict']}")
        if result["indicators"]:
            print("[*] المؤشرات:")
            for ind in result["indicators"]:
                print(f"    - {ind}")


if __name__ == "__main__":
    main()