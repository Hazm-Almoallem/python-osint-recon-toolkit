[![CI](https://github.com/Hazm-Almoallem/python-osint-recon-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Hazm-Almoallem/python-osint-recon-toolkit/actions/workflows/ci.yml)

**Languages:** [English](README.md) | [العربية](README.ar.md)

# Python OSINT & Recon Toolkit

A collection of beginner-friendly Python CLI tools for ethical OSINT and
reconnaissance. All tools are local-first, documented, and CI-tested.

> Built as a learning portfolio project. Use only on assets you own or have
> explicit permission to assess.

## Tools

| Tool | File | Purpose |
|---|---|---|
| Email Header Analyzer | `email_header_analyzer.py` | Parse `.eml` headers: Received hops, IPs, SPF/DKIM/DMARC, Reply-To mismatch |
| DNS Recon | `dns_recon.py` | Query A/AAAA/MX/TXT/NS + subdomains from crt.sh |
| Dork Builder | `dork_builder.py` | Generate safe Google Dorks by category (files, admin, config, ...) |
| HTTP Header Auditor | `http_header_auditor.py` | Audit security headers + inspect TLS certificate |
| Username Checker | `username_checker.py` | Check a username across public profile URLs (rate-limited) |
| Metadata Extractor | `metadata_extractor.py` | Extract metadata from images, DOCX/XLSX/PPTX, and PDF |

## Quick Start

```bash
git clone https://github.com/Hazm-Almoallem/python-osint-recon-toolkit.git
cd python-osint-recon-toolkit
pip install -r requirements.txt

# Try the tools:
python email_header_analyzer.py suspicious.eml
python dns_recon.py example.com --crt
python dork_builder.py example.com --categories files,admin --format md
python http_header_auditor.py https://example.com --tls
python username_checker.py hazm
python metadata_extractor.py report.docx photo.jpg --json
```

## Requirements

- Python 3.9+
- `Pillow` (metadata images)
- `dnspython` (DNS queries)

```bash
pip install -r requirements.txt
```

## Usage

### 1. Email Header Analyzer
```bash
python email_header_analyzer.py suspicious.eml
python email_header_analyzer.py headers.txt --json
```

### 2. DNS Recon
```bash
python dns_recon.py example.com
python dns_recon.py example.com --crt --json
```

### 3. Dork Builder
```bash
python dork_builder.py example.com
python dork_builder.py example.com --categories files,admin --format md
python dork_builder.py example.com --extra-keyword password --format json
```

### 4. HTTP Header Auditor
```bash
python http_header_auditor.py https://example.com
python http_header_auditor.py https://example.com --tls
python http_header_auditor.py --headers-file headers.txt --json
```

### 5. Username Checker
```bash
python username_checker.py hazm
python username_checker.py hazm --platforms github,gitlab,pypi --json
```

### 6. Metadata Extractor
```bash
python metadata_extractor.py report.docx photo.jpg
python metadata_extractor.py document.pdf --json
```

## Security Notes

- All tools are **educational and defensive/OSINT**; none perform exploitation or credential attacks.
- `email_header_analyzer.py` only inspects headers you already have; it never connects to mail servers.
- `dns_recon.py --crt` queries **public** Certificate Transparency logs via crt.sh (requires internet).
- `dork_builder.py` only prints dorks; it does not query search engines.
- `http_header_auditor.py` sends a single request per run; use on domains you own or have permission to test.
- `username_checker.py` makes **public** HTTP requests with a clear User-Agent and a small thread pool; respect rate limits.
- `metadata_extractor.py` reads files locally and never uploads them.

## Skills Demonstrated

Python · CLI design (`argparse`) · Email parsing (`email.policy`) · Regex ·
DNS (`dnspython`) · HTTP & TLS (`urllib`, `ssl`, `socket`) · Info-leak detection ·
Concurrency (`ThreadPoolExecutor`) · Metadata formats (EXIF, OOXML, PDF) ·
Unit testing (`pytest`) · CI (GitHub Actions)

## License

MIT — see [LICENSE](LICENSE).