"""Unit tests for the Python OSINT Recon Toolkit."""

import json
import sys
import zipfile
from pathlib import Path

import pytest
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import dns_recon  # noqa: E402
import dork_builder  # noqa: E402
import email_header_analyzer as eha  # noqa: E402
import http_header_auditor as hha  # noqa: E402
import metadata_extractor as mx  # noqa: E402
import username_checker as uc  # noqa: E402


# ---------------------- email_header_analyzer ----------------------

class TestEmailHeaders:
    SAMPLE_SUSPICIOUS = (
        "Received: from mail.evil.xyz (198.51.100.7) by mx.company.com\n"
        "Authentication-Results: mx.company.com; spf=fail dkim=none dmarc=fail\n"
        "From: CEO <ceo@company.com>\n"
        "Reply-To: attacker@evil.xyz\n"
        "Return-Path: <bounce@evil.xyz>\n"
        "To: victim@company.com\n"
        "Subject: Urgent Invoice\n"
        "Date: Mon, 01 Jan 2026 10:00:00 +0000\n"
        "\nBody"
    )

    SAMPLE_CLEAN = (
        "Received: from mail.company.com (203.0.113.5) by mx.company.com\n"
        "Authentication-Results: mx.company.com; spf=pass dkim=pass dmarc=pass\n"
        "From: HR <hr@company.com>\n"
        "Return-Path: <hr@company.com>\n"
        "To: employee@company.com\n"
        "Subject: Meeting\n"
        "Message-ID: <abc123@company.com>\n"
        "Date: Mon, 01 Jan 2026 10:00:00 +0000\n"
        "\nBody"
    )

    def test_suspicious_email_flags(self):
        res = eha.analyze_headers(self.SAMPLE_SUSPICIOUS)
        assert res["from_domain"] == "company.com"
        assert res["reply_to_domain"] == "evil.xyz"
        assert "198.51.100.7" in res["received_ips"]
        assert res["risk_score"] >= 6
        assert "خطير" in res["verdict"]
        assert any("Reply-To" in i for i in res["indicators"])

    def test_clean_email_low_risk(self):
        res = eha.analyze_headers(self.SAMPLE_CLEAN)
        assert res["risk_score"] <= 1
        assert "منخفض" in res["verdict"]


# ---------------------- dns_recon ----------------------

class TestDNSRecon:
    def test_normalize_domain(self):
        assert dns_recon.normalize_domain("HTTPS://Example.COM/path") == "example.com"
        assert dns_recon.normalize_domain("example.com:443") == "example.com"
        assert dns_recon.normalize_domain(" sub.example.com. ") == "sub.example.com"

    def test_is_subdomain_of(self):
        assert dns_recon.is_subdomain_of("api.example.com", "example.com") is True
        assert dns_recon.is_subdomain_of("example.com", "example.com") is True
        assert dns_recon.is_subdomain_of("evil-example.com", "example.com") is False

    def test_extract_crtsh_json(self):
        payload = json.dumps([
            {"name_value": "app.example.com\n*.api.example.com"},
            {"name_value": "other.org"},
        ])
        subs = dns_recon.extract_hostnames_from_crtsh_json(payload, "example.com")
        assert "app.example.com" in subs
        assert "api.example.com" in subs
        assert "other.org" not in subs

    def test_invalid_json_returns_empty(self):
        assert dns_recon.extract_hostnames_from_crtsh_json("not-json", "example.com") == []


# ---------------------- dork_builder ----------------------

class TestDorkBuilder:
    def test_build_dorks_contains_expected(self):
        dorks = dork_builder.build_dorks("example.com", categories=["files", "admin"])
        joined = "\n".join(dorks)
        assert "site:example.com filetype:pdf" in joined
        assert "site:example.com inurl:admin" in joined

    def test_no_duplicates(self):
        dorks = dork_builder.build_dorks("example.com",
                                         categories=["files", "admin", "login"])
        assert len(dorks) == len(set(dorks))

    def test_extra_keyword(self):
        dorks = dork_builder.build_dorks("example.com", categories=["files"],
                                         extra_keywords=["password"])
        assert all("password" in d for d in dorks)

    def test_invalid_domain_raises(self):
        with pytest.raises(ValueError):
            dork_builder.build_dorks("not a domain")

    def test_invalid_category_raises(self):
        with pytest.raises(ValueError):
            dork_builder.build_dorks("example.com", categories=["nope"])

    def test_format_md(self):
        md = dork_builder.format_dorks(["site:example.com filetype:pdf"], "md")
        assert "| # | Dork |" in md
        assert "`site:example.com filetype:pdf`" in md


# ---------------------- http_header_auditor ----------------------

class TestHeaderAuditor:
    def test_strong_headers_score_high(self):
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        }
        res = hha.audit_headers(headers)
        assert res["score"] == res["max_score"]
        assert res["percentage"] == 100.0
        assert res["info_leaks"] == {}

    def test_missing_headers_score_low(self):
        res = hha.audit_headers({})
        assert res["score"] == 0
        assert res["percentage"] == 0.0

    def test_info_leak_detected(self):
        res = hha.audit_headers({"Server": "nginx/1.20", "X-Powered-By": "PHP/8.1"})
        assert "server" in res["info_leaks"]
        assert "x-powered-by" in res["info_leaks"]

    def test_parse_raw_headers(self):
        raw = (
            "HTTP/1.1 200 OK\r\n"
            "Server: nginx\r\n"
            "X-Frame-Options: SAMEORIGIN\r\n"
            "Content-Security-Policy: default-src 'self'\r\n\r\n"
        )
        parsed = hha.parse_raw_headers(raw)
        assert parsed["server"] == "nginx"
        assert parsed["x-frame-options"] == "SAMEORIGIN"
        assert parsed["content-security-policy"] == "default-src 'self'"


# ---------------------- username_checker ----------------------

class TestUsernameChecker:
    def test_validate_username(self):
        assert uc.validate_username("hazm") == "hazm"
        assert uc.validate_username("hazm.dev-1") == "hazm.dev-1"
        with pytest.raises(ValueError):
            uc.validate_username("bad name")
        with pytest.raises(ValueError):
            uc.validate_username("-starts-with-dash")

    def test_evaluate_status(self):
        gh = uc.PLATFORMS["github"]
        assert uc.evaluate_status(gh, 200) == "found"
        assert uc.evaluate_status(gh, 404) == "not_found"
        assert uc.evaluate_status(gh, 429) == "rate_limited"
        assert uc.evaluate_status(gh, 403) == "blocked"
        assert uc.evaluate_status(gh, 500) == "unknown"

    def test_evaluate_hn_needs_karma(self):
        hn = uc.PLATFORMS["hackernews"]
        assert uc.evaluate_status(hn, 200, "no such user page") == "not_found"
        assert uc.evaluate_status(hn, 200, "karma: 1234") == "found"

    def test_summarize(self):
        results = [
            {"platform": "github", "url": "", "status": "found"},
            {"platform": "gitlab", "url": "", "status": "not_found"},
            {"platform": "pypi", "url": "", "status": "found"},
        ]
        summary = uc.summarize(results)
        assert summary == {"found": 2, "not_found": 1}


# ---------------------- metadata_extractor ----------------------

class TestMetadataExtractor:
    def test_extract_docx_core_props(self, tmp_path):
        docx = tmp_path / "sample.docx"
        with zipfile.ZipFile(docx, "w") as z:
            z.writestr("word/document.xml", "<w:document/>")
            z.writestr(
                "docProps/core.xml",
                '<?xml version="1.0"?>'
                '<cp:coreProperties '
                'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
                'xmlns:dc="http://purl.org/dc/elements/1.1/">'
                '<dc:creator>Hazm</dc:creator>'
                '<cp:lastModifiedBy>Editor</cp:lastModifiedBy>'
                '</cp:coreProperties>',
            )
        meta = mx.extract_metadata(docx)
        assert meta["kind"] == "docx"
        assert meta["data"]["core"]["creator"] == "Hazm"
        assert meta["data"]["core"]["lastModifiedBy"] == "Editor"

    def test_extract_pdf_fields(self, tmp_path):
        pdf = tmp_path / "sample.pdf"
        pdf.write_bytes(
            b"%PDF-1.4\n"
            b"/Author (Hazm Almoallem)\n"
            b"/Producer (TestPDF 1.0)\n"
            b"/Title (Demo)\n"
            b"%%EOF"
        )
        meta = mx.extract_metadata(pdf)
        assert meta["kind"] == "pdf"
        assert meta["data"]["Author"] == "Hazm Almoallem"
        assert meta["data"]["Producer"] == "TestPDF 1.0"
        assert meta["data"]["Title"] == "Demo"

    def test_extract_image_metadata(self, tmp_path):
        img_path = tmp_path / "pic.png"
        Image.new("RGB", (32, 16), color=(255, 0, 0)).save(img_path, "PNG")
        meta = mx.extract_metadata(img_path)
        assert meta["kind"] == "image"
        assert meta["data"]["format"] == "PNG"
        assert meta["data"]["size"] == [32, 16]
        assert meta["data"]["mode"] == "RGB"
