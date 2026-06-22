import os
import re
import shutil
import subprocess
from datetime import date, datetime
from pathlib import Path


def _find_adb():
    found = shutil.which("adb")
    if found:
        return found
    candidates = []
    for root in (os.getenv("ANDROID_HOME"), os.getenv("ANDROID_SDK_ROOT")):
        if root:
            candidates.append(Path(root) / "platform-tools" / "adb.exe")
    candidates.append(Path.home() / "AppData" / "Local" / "Android" / "Sdk" / "platform-tools" / "adb.exe")
    return str(next((item for item in candidates if item.exists()), ""))


def _run_adb(args, timeout=15):
    adb = _find_adb()
    if not adb:
        raise RuntimeError("ADB was not found. Install Android SDK Platform Tools or add adb to PATH.")
    result = subprocess.run(
        [adb, *args], capture_output=True, text=True, timeout=timeout, check=False
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "ADB command failed")
    return result.stdout.strip()


def detect_devices():
    if not _find_adb():
        return [{"serial": "", "status": "ADB not installed", "model": ""}]
    try:
        output = _run_adb(["devices", "-l"])
    except Exception as exc:
        return [{"serial": "", "status": str(exc), "model": ""}]
    devices = []
    for line in output.splitlines()[1:]:
        if not line.strip():
            continue
        parts = line.split()
        serial = parts[0]
        status = parts[1] if len(parts) > 1 else "unknown"
        model_match = re.search(r"model:([^ ]+)", line)
        devices.append(
            {"serial": serial, "status": status, "model": model_match.group(1) if model_match else ""}
        )
    return devices


def _property(serial, name):
    return _run_adb(["-s", serial, "shell", "getprop", name])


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


def scan_device(serial):
    allowed = {item["serial"] for item in detect_devices() if item.get("status") == "device"}
    if serial not in allowed:
        raise RuntimeError("The selected device is not connected or has not authorized this computer.")

    props = {
        "manufacturer": _property(serial, "ro.product.manufacturer"),
        "model": _property(serial, "ro.product.model"),
        "android_version": _property(serial, "ro.build.version.release"),
        "sdk": _property(serial, "ro.build.version.sdk"),
        "security_patch": _property(serial, "ro.build.version.security_patch"),
        "build_fingerprint": _property(serial, "ro.build.fingerprint"),
        "verified_boot": _property(serial, "ro.boot.verifiedbootstate"),
        "flash_locked": _property(serial, "ro.boot.flash.locked"),
        "ro_secure": _property(serial, "ro.secure"),
        "ro_debuggable": _property(serial, "ro.debuggable"),
    }
    selinux = _run_adb(["-s", serial, "shell", "getenforce"])
    adb_enabled = _run_adb(["-s", serial, "shell", "settings", "get", "global", "adb_enabled"])
    package_count = len(
        [line for line in _run_adb(["-s", serial, "shell", "pm", "list", "packages"]).splitlines() if line]
    )
    findings = []

    patch = props["security_patch"]
    try:
        patch_date = datetime.strptime(patch, "%Y-%m-%d").date()
        age = (date.today() - patch_date).days
        if age > 180:
            findings.append(_finding(
                "DEV-PATCH-001", "Outdated Android security patch", "High", "Firmware & Boot Integrity",
                "The installed Android security patch is more than six months old.",
                {"security_patch": patch, "age_days": age},
                "Install the latest official security update supplied by the device vendor.",
            ))
    except ValueError:
        findings.append(_finding(
            "DEV-PATCH-002", "Security patch level unavailable", "Medium", "Firmware & Boot Integrity",
            "The device did not provide a valid Android security patch date.",
            {"security_patch": patch or "not reported"},
            "Confirm that the device runs supported, official firmware.",
        ))

    if props["verified_boot"].lower() not in {"green", ""}:
        findings.append(_finding(
            "DEV-BOOT-001", "Verified Boot is not in trusted state", "High", "Firmware & Boot Integrity",
            "Android Verified Boot did not report the expected green state.",
            {"verified_boot_state": props["verified_boot"]},
            "Restore trusted vendor firmware and enable Verified Boot.",
        ))
    if props["flash_locked"] == "0":
        findings.append(_finding(
            "DEV-BOOT-002", "Bootloader appears unlocked", "High", "Firmware & Boot Integrity",
            "The bootloader property indicates that flashing is unlocked.",
            {"ro.boot.flash.locked": "0"},
            "After installing trusted firmware, lock the bootloader according to vendor guidance.",
        ))
    if selinux.lower() != "enforcing":
        findings.append(_finding(
            "DEV-OS-001", "SELinux is not enforcing", "High", "OS & Kernel Misconfigurations",
            "SELinux is not operating in enforcing mode.", {"getenforce": selinux},
            "Use production firmware configured with SELinux Enforcing.",
        ))
    if props["ro_debuggable"] == "1":
        findings.append(_finding(
            "DEV-OS-002", "Device build is debuggable", "Medium", "OS & Kernel Misconfigurations",
            "The Android build reports that system debugging features are enabled.",
            {"ro.debuggable": "1"}, "Use a non-debuggable production build.",
        ))
    if adb_enabled == "1":
        findings.append(_finding(
            "DEV-OS-003", "USB debugging is enabled", "Low", "OS & Kernel Misconfigurations",
            "USB debugging increases exposure when the device trusts an unsafe computer.",
            {"adb_enabled": "1"}, "Disable USB debugging when security testing is complete.",
        ))

    metadata = {**props, "serial": serial, "selinux": selinux, "installed_packages": package_count}
    return findings, metadata
