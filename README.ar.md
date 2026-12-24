[![CI](https://github.com/Hazm-Almoallem/python-osint-recon-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Hazm-Almoallem/python-osint-recon-toolkit/actions/workflows/ci.yml)

**اللغات:** [English](README.md) | [العربية](README.ar.md)

# صندوق أدوات OSINT والاستطلاع بلغة بايثون

مجموعة أدوات سطر أوامر بلغة بايثون للاستطلاع الأخلاقي و OSINT.
جميع الأدوات تعمل محلياً قدر الإمكان، موثّقة، ومختبَرة عبر CI.

> مشروع تعليمي لبناء معرض الأعمال. استخدمه فقط على أصول تملكها أو لديك إذن صريح بفحصها.

## الأدوات

| الأداة | الملف | الغرض |
|---|---|---|
| محلل ترويسات البريد | `email_header_analyzer.py` | تحليل ترويسات `.eml`: قفزات Received، عناوين IP، SPF/DKIM/DMARC، واختلاف Reply-To |
| استطلاع DNS | `dns_recon.py` | استعلام A/AAAA/MX/TXT/NS + استخراج النطاقات الفرعية من crt.sh |
| مولّد Google Dorks | `dork_builder.py` | توليد Dorks آمنة مصنّفة (ملفات، لوحات تحكم، إعدادات...) |
| مدقق ترويسات HTTP | `http_header_auditor.py` | تدقيق ترويسات الأمان + فحص شهادة TLS |
| مدقق أسماء المستخدمين | `username_checker.py` | فحص اسم مستخدم على صفحات ملفات عامة (بمهلة محدودة) |
| مستخرج الميتاداتا | `metadata_extractor.py` | استخراج الميتاداتا من الصور و DOCX/XLSX/PPTX و PDF |

## تجربة سريعة (Quick Start)

```bash
git clone https://github.com/Hazm-Almoallem/python-osint-recon-toolkit.git
cd python-osint-recon-toolkit
pip install -r requirements.txt

# جرّب الأدوات:
python email_header_analyzer.py suspicious.eml
python dns_recon.py example.com --crt
python dork_builder.py example.com --categories files,admin --format md
python http_header_auditor.py https://example.com --tls
python username_checker.py hazm
python metadata_extractor.py report.docx photo.jpg --json
```

## المتطلبات

- Python 3.9 أو أحدث
- مكتبة `Pillow` (صور وميتاداتا)
- مكتبة `dnspython` (استعلامات DNS)

```bash
pip install -r requirements.txt
```

## طريقة الاستخدام

### 1. محلل ترويسات البريد
```bash
python email_header_analyzer.py suspicious.eml
python email_header_analyzer.py headers.txt --json
```

### 2. استطلاع DNS
```bash
python dns_recon.py example.com
python dns_recon.py example.com --crt --json
```

### 3. مولّد Google Dorks
```bash
python dork_builder.py example.com
python dork_builder.py example.com --categories files,admin --format md
python dork_builder.py example.com --extra-keyword password --format json
```

### 4. مدقق ترويسات HTTP
```bash
python http_header_auditor.py https://example.com
python http_header_auditor.py https://example.com --tls
python http_header_auditor.py --headers-file headers.txt --json
```

### 5. مدقق أسماء المستخدمين
```bash
python username_checker.py hazm
python username_checker.py hazm --platforms github,gitlab,pypi --json
```

### 6. مستخرج الميتاداتا
```bash
python metadata_extractor.py report.docx photo.jpg
python metadata_extractor.py document.pdf --json
```

## ملاحظات أمنية

- جميع الأدوات **تعليمية ودفاعية/OSINT**؛ لا تقوم بأي استغلال أو هجوم على كلمات المرور.
- `email_header_analyzer.py` يفحص ترويسات بحوزتك فقط ولا يتصل بخوادم البريد.
- `dns_recon.py --crt` يستعلم عن **سجلات شفافية الشهادات العامة** عبر crt.sh (يتطلب إنترنت).
- `dork_builder.py` يطبع الاستعلامات فقط ولا يستعلم من محركات البحث.
- `http_header_auditor.py` يرسل طلباً واحداً لكل تشغيل؛ استخدمه على نطاقات تملكها أو لديك إذن بفحصها.
- `username_checker.py` ينفّذ طلبات HTTP **عامة** بترويسة User-Agent واضحة وبعدد خيوط محدود؛ احترم حدود المعدل.
- `metadata_extractor.py` يقرأ الملفات محلياً ولا يرفعها لأي مكان.

## المهارات الموضحة في المشروع

Python · تصميم أدوات سطر الأوامر (`argparse`) · تحليل البريد (`email.policy`) · Regex ·
DNS (`dnspython`) · HTTP و TLS (`urllib`, `ssl`, `socket`) · كشف تسريب المعلومات ·
التوازي (`ThreadPoolExecutor`) · صيغ ميتاداتا (EXIF, OOXML, PDF) ·
اختبارات (`pytest`) · CI (GitHub Actions)

## الترخيص

MIT — راجع [LICENSE](LICENSE).