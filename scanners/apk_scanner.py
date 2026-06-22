import hashlib
import os
import re
import shutil
import subprocess
import zipfile
from pathlib import Path


URL_PATTERN = re.compile(rb"http://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}")
SECRET_PATTERNS = {
    "Credential-like assignment": re.compile(
        rb"(?i)(api[ _-]?key|password|passwd|secret|token)[\"' :=]{1,12}[A-Za-z0-9_@.\-]{6,}"
    ),
    "Embedded secret key": re.compile(rb"(?i)[A-Za-z0-9_\-]{0,16}secretkey[A-Za-z0-9_\-]{0,16}"),
    "AWS access key": re.compile(rb"AKIA[0-9A-Z]{16}"),
}
NON_NETWORK_HTTP_PREFIXES = ("http://schemas.android.com/",)
STORAGE_MARKERS = {
    b"SharedPreferences": "SharedPreferences usage",
    b"getExternalStorageDirectory": "external storage usage",
    b"openOrCreateDatabase": "local database usage",
    b"SQLiteDatabase": "SQLite database usage",
}


def _sdk_root():
    configured = os.getenv("ANDROID_SDK_ROOT") or os.getenv("ANDROID_HOME")
    return Path(configured) if configured else Path.home() / "AppData" / "Local" / "Android" / "Sdk"


def _find_build_tool(filename):
    candidates = sorted((_sdk_root() / "build-tools").glob(f"*/{filename}"), reverse=True)
    return str(candidates[0]) if candidates else ""


def _find_apksigner():
    found = shutil.which("apksigner") or shutil.which("apksigner.bat")
    if found:
        return found
    return _find_build_tool("apksigner.bat")


def _verify_signature(path):
    signer = _find_apksigner()
    if not signer:
        return None, "Android apksigner is not installed."
    environment = os.environ.copy()
    if not environment.get("JAVA_HOME"):
        bundled_java = Path("C:/Program Files/Android/Android Studio/jbr")
        if bundled_java.exists():
            environment["JAVA_HOME"] = str(bundled_java)
    result = subprocess.run(
        [signer, "verify", "--verbose", str(path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        env=environment,
    )
    details = (result.stdout + "\n" + result.stderr).strip()
    return result.returncode == 0, details[-1000:]


def _read_manifest(path):
    aapt2 = _find_build_tool("aapt2.exe")
    if not aapt2:
        return ""
    result = subprocess.run(
        [aapt2, "dump", "xmltree", str(path), "--file", "AndroidManifest.xml"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return result.stdout if result.returncode == 0 else ""


def _manifest_components(manifest_text):
    components = []
    current = None
    for line in manifest_text.splitlines():
        element = re.search(r"E: (activity|service|receiver|provider) ", line)
        if element:
            current = {"type": element.group(1), "name": "unknown", "exported": False}
            components.append(current)
            continue
        if not current:
            continue
        name = re.search(r":name\([^)]*\)=\"([^\"]+)\"", line)
        if name and current["name"] == "unknown":
            current["name"] = name.group(1)
        if ":exported" in line and "=true" in line:
            current["exported"] = True
    return components


def _finding(rule_id, title, severity, category, description, evidence, remediation):
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "category": category,
        "description": description,
        "evidence": evidence,
        "remediation": remediation,
    }


def _hash_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_apk(path):
    path = Path(path)
    if not zipfile.is_zipfile(path):
        raise ValueError("The uploaded file is not a valid APK/ZIP package.")

    findings = []
    manifest_text = _read_manifest(path)
    manifest_components = _manifest_components(manifest_text)
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        total_size = sum(item.file_size for item in entries)
        if total_size > 1024 * 1024 * 1024:
            raise ValueError("APK expands beyond the 1 GB safety limit.")
        if len(entries) > 100_000:
            raise ValueError("APK contains an unsafe number of files.")

        names = [item.filename for item in entries]
        dex_files = [name for name in names if re.fullmatch(r"classes\d*\.dex", name)]
        native_libs = [name for name in names if name.startswith("lib/") and name.endswith(".so")]
        signature_valid, signature_details = _verify_signature(path)
        if signature_valid is False:
            findings.append(_finding(
                "APK-SIGN-001", "APK signature verification failed", "High",
                "Code Quality & Reverse Engineering Risks",
                "Android apksigner could not verify this APK. It may be an unsigned intermediate build or damaged package.",
                {"apksigner": signature_details},
                "Build and upload the final signed debug or release APK, then verify it with Android apksigner.",
            ))

        cleartext_urls = set()
        detected_secrets = []
        storage_indicators = set()
        logging_files = set()
        sql_files = set()
        input_validation_indicators = set()
        inspected = 0
        for item in entries:
            if item.file_size > 25 * 1024 * 1024 or item.is_dir():
                continue
            if not item.filename.endswith((".dex", ".xml", ".json", ".properties", ".txt", ".js", ".html")):
                continue
            data = archive.read(item)
            inspected += len(data)
            for match in URL_PATTERN.findall(data):
                url = match.decode("utf-8", errors="replace")[:250]
                if not url.startswith(NON_NETWORK_HTTP_PREFIXES):
                    cleartext_urls.add(url)
            for label, pattern in SECRET_PATTERNS.items():
                if pattern.search(data):
                    detected_secrets.append({"type": label, "file": item.filename})
            for marker, label in STORAGE_MARKERS.items():
                if marker in data:
                    storage_indicators.add(label)
            lowered = data.lower()
            if (b"android/util/log" in lowered or b"log;" in lowered) and any(
                term in lowered for term in (b"password", b"credit", b"secret", b"token")
            ):
                logging_files.add(item.filename)
            if b"rawquery" in lowered and (b"select " in lowered or b"where " in lowered):
                sql_files.add(item.filename)
            if b"setjavascriptenabled" in lowered:
                input_validation_indicators.add("JavaScript-enabled WebView")
            if b"getintent" in lowered and (b"loadurl" in lowered or b"getdata" in lowered):
                input_validation_indicators.add("external Intent data used by a web/URI flow")

        if cleartext_urls:
            findings.append(_finding(
                "APK-NET-001", "Potential cleartext HTTP endpoints detected", "Medium",
                "Insecure Network Communication",
                "The APK contains one or more non-TLS HTTP addresses. Static presence does not prove that sensitive data is transmitted.",
                {"examples": sorted(cleartext_urls)[:10]},
                "Use HTTPS with correct certificate validation and disable cleartext traffic.",
            ))
        if detected_secrets:
            findings.append(_finding(
                "APK-AUTH-001", "Possible hardcoded credentials or secrets", "High",
                "Broken Authentication & Session Management",
                "Secret-like values were detected in packaged application files.",
                {"matches": detected_secrets[:10]},
                "Remove secrets from client code, rotate exposed values and use a secure backend.",
            ))
        if storage_indicators:
            findings.append(_finding(
                "APK-STORAGE-001", "Potential insecure local data storage", "Medium",
                "Insecure Data Storage",
                "The APK uses storage APIs commonly associated with locally persisted sensitive information.",
                {"indicators": sorted(storage_indicators)},
                "Confirm what data is stored, avoid external storage for secrets, and protect sensitive local data with Android Keystore-backed encryption.",
            ))
        if logging_files:
            findings.append(_finding(
                "APK-STORAGE-002", "Potential sensitive information logging", "Medium",
                "Insecure Data Storage",
                "Logging APIs and sensitive-data terms occur in the same packaged code files.",
                {"files": sorted(logging_files)[:10], "confidence": "static indicator"},
                "Remove sensitive values from production logs and review logging calls using source-level analysis.",
            ))
        if sql_files:
            findings.append(_finding(
                "APK-CODE-003", "Potential SQL injection pattern", "High",
                "Code Quality & Reverse Engineering Risks",
                "Raw SQL query APIs and query strings occur together and require source-level validation for unsafe concatenation.",
                {"files": sorted(sql_files)[:10], "confidence": "static indicator"},
                "Use parameterized queries or selection arguments and validate untrusted input.",
            ))
        exported = [item for item in manifest_components if item["exported"]]
        if exported:
            findings.append(_finding(
                "APK-CODE-004", "Exported Android components detected", "Medium",
                "Code Quality & Reverse Engineering Risks",
                "One or more components are explicitly exported and may be reachable by other applications.",
                {"components": exported[:20]},
                "Export only required components and protect sensitive entry points with signature-level permissions and input validation.",
            ))
        exposed_providers = [item for item in exported if item["type"] == "provider"]
        if exposed_providers and "android:permission" not in manifest_text:
            findings.append(_finding(
                "APK-AUTH-002", "Weak access control on exported provider", "High",
                "Broken Authentication & Session Management",
                "An exported content provider was detected without an application permission in the manifest output.",
                {"providers": exposed_providers},
                "Make the provider private or enforce a suitable signature-level read/write permission.",
            ))
        if input_validation_indicators:
            findings.append(_finding(
                "APK-CODE-005", "Potential improper input validation", "Medium",
                "Code Quality & Reverse Engineering Risks",
                "The APK contains web or URI processing patterns that require validation of externally controlled input.",
                {"indicators": sorted(input_validation_indicators), "confidence": "static indicator"},
                "Allowlist accepted schemes, hosts and paths; sanitize input before using it in WebView, URI or database operations.",
            ))
        if "android:debuggable" in manifest_text and "=true" in manifest_text:
            findings.append(_finding(
                "APK-CODE-006", "Application is debuggable", "Medium",
                "Code Quality & Reverse Engineering Risks",
                "The manifest enables application debugging.",
                {"android:debuggable": True},
                "Disable debugging in production release builds.",
            ))
        if "android:allowBackup" in manifest_text and re.search(r":allowBackup[^\n]*=true", manifest_text):
            findings.append(_finding(
                "APK-STORAGE-003", "Application backups are allowed", "Medium",
                "Insecure Data Storage",
                "The manifest permits application backup, which can expose stored data on affected Android configurations.",
                {"android:allowBackup": True},
                "Disable backups for sensitive applications or define secure backup and data-extraction rules.",
            ))
        if native_libs:
            findings.append(_finding(
                "APK-CODE-002", "Native code requires additional review", "Info",
                "Code Quality & Reverse Engineering Risks",
                "Native libraries are included and cannot be fully evaluated by basic source rules.",
                {"native_library_count": len(native_libs)},
                "Review native libraries with appropriate binary-analysis tools.",
            ))

    metadata = {
        "filename": path.name.split("-", 1)[-1],
        "size_bytes": path.stat().st_size,
        "sha256": _hash_file(path),
        "archive_entries": len(entries),
        "dex_files": len(dex_files),
        "native_libraries": len(native_libs),
        "bytes_inspected": inspected,
        "signature_verified": signature_valid,
        "manifest_analyzed": bool(manifest_text),
        "analysis_note": "Prototype manifest, DEX-string and signature analysis. JADX remains recommended for source-level confirmation.",
    }
    return findings, metadata
