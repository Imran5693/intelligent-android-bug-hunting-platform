<p align="center">
  <img src="assets/saif-way-technology-logo.png" alt="Saif Way Technology" width="180">
</p>

<h1 align="center">Intelligent Android Bug Hunting Platform</h1>

<p align="center">
  A local, explainable Android device and APK security scanner with deterministic rules, evidence-based reporting and Ollama-powered analysis.
</p>

<p align="center"><strong>Software Engineering / Cybersecurity Student Prototype</strong></p>

## Overview

The Intelligent Bug Hunting Platform provides one web-based workflow for authorized Android security assessment. It detects an emulator or USB-connected Android phone through ADB, performs non-rooted device checks, analyzes uploaded APK files, categorizes evidence according to the project requirements, and uses a local LLM to explain findings and remediation priorities.

The deterministic scanner discovers evidence. The LLM explains that evidence. Human review remains responsible for confirming exploitability.

## Screenshots

| Login | Dashboard |
|---|---|
| ![Branded login screen](docs/screenshots/login-page.jpg) | ![Security dashboard](docs/screenshots/dashboard.jpg) |

| Android device scan | APK scan result |
|---|---|
| ![Android emulator scan](docs/screenshots/device-scan-result.jpg) | ![Categorized APK findings](docs/screenshots/apk-scan-result.jpg) |

## Key features

- Local Flask and Jinja2 web dashboard
- Demo authentication and SQLite persistence
- Android emulator and authorized USB-device detection
- Allowlisted, non-rooted ADB security checks
- APK upload with archive safety limits
- APK signature verification with Android `apksigner`
- Binary manifest inspection with `aapt2`
- DEX-string and configuration security rules
- Project-category mapping, severity, evidence and remediation
- Immediate AI-analysis progress in the browser
- Structured local Ollama output plus raw-response review
- Printable security assessment report
- Modular Python scanner services and automated tests

## Three-tier architecture

![Three-tier architecture](assets/three-tier-architecture.png)

### Presentation tier

Flask-rendered Jinja2 pages, responsive CSS and small JavaScript modules provide login, device selection, APK upload, findings, AI progress and reporting.

### Application tier

The Flask backend coordinates authentication, scan execution, ADB commands, APK inspection, deterministic rules, local Ollama analysis and report generation.

### Data tier

SQLite stores users, scans, metadata, categorized findings, evidence and AI results. Uploaded APKs remain in the ignored local `instance` directory.

## Security categories

### Android device

- Firmware & Boot Integrity
- OS & Kernel Misconfigurations
- Network & Interface Exposure
- Cryptography & Key Management

### Android application

- Insecure Data Storage
- Broken Authentication & Session Management
- Insecure Network Communication
- Code Quality & Reverse Engineering Risks

## Implemented APK rules

| Rule family | Example indicator |
|---|---|
| Signature integrity | APK fails Android signature verification |
| Cleartext communication | Non-TLS `http://` endpoint embedded in the APK |
| Hardcoded credentials | Credential-like assignments or embedded secret keys |
| Insecure storage | SharedPreferences, SQLite or external-storage usage |
| Sensitive logging | Logging APIs combined with sensitive-data terms |
| SQL injection | Raw-query APIs appearing with SQL query strings |
| Exported components | Explicitly exported Android component |
| Weak access control | Exported provider without application permission |
| Improper input validation | WebView or external Intent/URI processing indicator |
| Production configuration | Debuggable application or backup exposure |

Static indicators require source-level or controlled runtime confirmation before being treated as proven exploitation.

## Requirements

### Hardware

- Windows or Linux development computer
- 8 GB RAM minimum; 16 GB recommended
- Approximately 30 GB free storage
- Hardware virtualization for Android Emulator
- Optional Android phone and USB data cable

### Software

- Python 3.10+
- Flask 3.1+
- Android Studio and Android SDK
- Android Platform Tools (`adb`)
- Android Build Tools (`aapt2` and `apksigner`)
- Android Emulator or an authorized USB-debugging-enabled phone
- Ollama with `qwen2.5-coder:14b`
- `embeddinggemma:latest` is optional for future retrieval-based assistance

## Quick start

```powershell
git clone https://github.com/Imran5693/intelligent-android-bug-hunting-platform.git
cd intelligent-android-bug-hunting-platform

python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000`.

Prototype credentials:

```text
Username: admin
Password: admin123
```

Set `DEFAULT_ADMIN_PASSWORD` before the first run and provide a stable `SECRET_KEY` for any environment beyond a local demonstration.

## Ollama setup

```powershell
ollama pull qwen2.5-coder:14b
ollama serve
```

The default model can be changed before starting Flask:

```powershell
$env:OLLAMA_MODEL = "llama3.1:latest"
python app.py
```

The LLM receives current structured findings only. APK files, passwords and private phone data are not intentionally sent to a cloud model.

## Android emulator setup

1. Open Android Studio Device Manager.
2. Create a Pixel virtual device.
3. Select an installed Google Play x86_64 system image.
4. Start the emulator and wait for the Android home screen.
5. Confirm the connection:

```powershell
& "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe" devices -l
```

Expected status:

```text
emulator-5554    device
```

## Real Android phone setup

1. Enable Developer Options.
2. Enable USB debugging.
3. Connect a USB data cable and choose File Transfer mode.
4. Approve the computer on the device.
5. Confirm that `adb devices -l` reports the status `device`.

Only scan devices and applications you own or are explicitly authorized to test.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Project structure

```text
ai/                 Local Ollama integration
scanners/           Device and APK deterministic scanners
templates/          Jinja2 pages
static/             CSS, JavaScript and branded images
tests/              Automated unit tests
docs/screenshots/   README demonstration screenshots
presentation/       Editable presentation and narration
app.py              Flask application and routes
database.py         SQLite schema and data access
```

## Presentation

- [Editable project demonstration slides](presentation/Intelligent_Bug_Hunting_Platform_Demo.pptx)
- [Slide narration notes](presentation/demo-narration.md)
- [YouTube thumbnail](presentation/youtube-thumbnail-android-bug-hunting.png)

## Prototype limitations

- The platform is not a production antivirus or malware sandbox.
- Static indicators may produce false positives and need analyst validation.
- Non-rooted ADB cannot decrypt HTTPS payloads.
- An emulator cannot reproduce vendor firmware or hardware-backed weaknesses.
- Scans currently run synchronously and target a local single-user demonstration.
- JADX source-level analysis and controlled dynamic testing remain future work.

## Safety and legal use

This repository is intended for defensive education and authorized testing. Do not use it to test devices, applications or accounts without explicit permission. The intentionally vulnerable training APK used during development is excluded from this repository.

## Brand

Developed and presented by **Saif Way Technology**.
