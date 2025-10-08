"""
sandbox_full_simulate.py

Full simulation to demonstrate:
 - USB/folder scanning + quarantine
 - Fake contacts push hook (attempts adb push if device present)
 - Fake GPS hook (emulator only)
 - Simulated network/dumpsys/log generation
 - GenAI + heuristic analysis on simulated logs
 - Generates enterprise_demo_report.txt and sample artifacts in logs/ and quarantine/

Place this file in the same folder as sandbox_full_isolation.py and run:
    python sandbox_full_simulate.py
"""

import os
from pathlib import Path
from datetime import datetime
import json
import time
import traceback

# Import core functions from your main script
import sandbox_full_isolation as core

# Paths
ROOT = Path.cwd()
EXAMPLES = ROOT / "examples"
FAKE_DATA = ROOT / "fake_data"
LOGS = ROOT / "logs"
QUARANTINE = ROOT / "quarantine"
REPORT = ROOT / "enterprise_demo_report.txt"

# Ensure dirs exist
for d in (EXAMPLES, FAKE_DATA, LOGS, QUARANTINE):
    d.mkdir(parents=True, exist_ok=True)

def make_dummy_files():
    print("[+] Creating dummy suspicious files in examples/")
    files = {
        "demo_malicious.apk": "DUMMY-APK-CONTENT",
        "demo_payload.js": "console.log('exfiltrate');",
        "demo_startup.sh": "#!/bin/sh\necho start\n"
    }
    for name, content in files.items():
        p = EXAMPLES / name
        if not p.exists():
            p.write_text(content, encoding="utf-8")
    print("    created:", ", ".join(files.keys()))

def make_fake_contacts_csv():
    FAKE_CONTACTS = FAKE_DATA / "fake_contacts.csv"
    if FAKE_CONTACTS.exists():
        print("[*] fake_contacts.csv already present")
        return FAKE_CONTACTS
    print("[+] Creating fake_contacts.csv")
    csv_text = "name,phone,email\nAlice,+919900000001,alice@example.com\nBob,+919900000002,bob@example.com\nMallory,+919900000003,mallory@example.com\n"
    FAKE_CONTACTS.write_text(csv_text, encoding="utf-8")
    return FAKE_CONTACTS

def run_usb_scan_and_quarantine():
    print("[*] Running USB/folder scan (examples/)...")
    suspicious = core.scan_usb_folder(str(EXAMPLES))
    lines = []
    if suspicious:
        lines.append("Suspicious items found:")
        for s in suspicious:
            lines.append(f"  {s}")
            try:
                core.quarantine_file(s)
                lines.append(f"    -> Quarantined: {Path(s).name}")
            except Exception as e:
                lines.append(f"    -> Failed to quarantine {s}: {e}")
    else:
        lines.append("No suspicious items found.")
    return lines

def attempt_push_fake_contacts(csv_path: Path):
    print("[*] Attempting to push fake contacts to device (if connected)...")
    try:
        ok = core.push_fake_contacts(str(csv_path))
        if ok:
            return ["Pushed fake contacts to device (sdcard)."]
        else:
            return ["Push failed or no device connected — fake contacts file remains local."]
    except Exception as e:
        return [f"push_fake_contacts() raised: {e}"]

def attempt_set_fake_gps(lat=12.9716, lon=77.5946):
    print("[*] Attempting to set fake GPS (emulator only)...")
    try:
        ok = core.set_fake_gps(lat, lon)
        if ok:
            return [f"Fake GPS set to lat={lat}, lon={lon} (emulator)."]
        else:
            return [f"Fake GPS not set (emulator not running or device not enabled for mock locations)."]
    except Exception as e:
        return [f"set_fake_gps() raised: {e}"]

def simulate_network_and_dumpsys():
    """Create a combined simulated log text (logcat + dumpsys + netstat) and write to logs/"""
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    simulated_log = LOGS / f"sim_log_{ts}.txt"
    parts = []
    parts.append("LOGCAT: INFO App started")
    parts.append("LOGCAT: DEBUG Called getLastKnownLocation")
    parts.append("LOGCAT: WARN Attempt to open socket to 198.51.100.23:443")
    parts.append("DUMPSYS: Permission android.permission.READ_SMS granted to com.example.badapp")
    parts.append("NETSTAT: tcp 0 0 192.0.2.10:43210 198.51.100.23:443 ESTABLISHED")
    content = "\n".join(parts)
    simulated_log.write_text(content, encoding="utf-8")
    print(f"[+] Simulated combined log written to {simulated_log}")
    return simulated_log, content

def run_genai_on_text(text):
    print("[*] Running GenAI/heuristic analysis on simulated logs...")
    try:
        res = core.genai_analyze_text(text)
        # ensure keys
        verdict = res.get("verdict")
        confidence = res.get("confidence")
        explanation = res.get("explanation")
        return {"verdict": verdict, "confidence": confidence, "explanation": explanation}
    except Exception as e:
        traceback.print_exc()
        # fallback to heuristics
        heur = core.simple_heuristic_analyze(text)
        score = heur.get("score", 0)
        if score >= 25:
            v = "Suspicious"
        elif score >= 10:
            v = "Possibly Suspicious"
        else:
            v = "Safe"
        return {"verdict": v, "confidence": 50, "explanation": "Fallback heuristic used: " + "; ".join(heur.get("reasons", []))}

def append_report_section(title, lines):
    with open(REPORT, "a", encoding="utf-8") as f:
        f.write(f"\n\n=== {title} ===\n")
        for L in lines:
            if isinstance(L, dict):
                f.write(json.dumps(L, indent=2) + "\n")
            else:
                f.write(str(L) + "\n")

def run_full_simulation():
    # clean previous report
    if REPORT.exists():
        REPORT.unlink()
    header = f"Enterprise-style Sandbox Demo Report\nRun at: {datetime.utcnow().isoformat()} UTC\n"
    REPORT.write_text(header, encoding="utf-8")
    print(header)

    # 1. Create dummy inputs
    make_dummy_files()
    fake_csv = make_fake_contacts_csv()

    # 2. USB scan & quarantine
    usb_lines = run_usb_scan_and_quarantine()
    append_report_section("USB Scan & Quarantine", usb_lines)

    # 3. Attempt fake contacts push
    push_lines = attempt_push_fake_contacts(fake_csv)
    append_report_section("Fake Contacts Push", push_lines)

    # 4. Attempt fake GPS set
    gps_lines = attempt_set_fake_gps()
    append_report_section("Fake GPS Set (Emulator)", gps_lines)

    # 5. Simulate network/dumpsys/logs and analyze using GenAI
    sim_log_path, sim_text = simulate_network_and_dumpsys()
    genai_res = run_genai_on_text(sim_text)
    append_report_section("Simulated Log Analysis (GenAI)", [genai_res])

    # 6. Extra: run quick audit flow to collect any real device outputs if connected
    try:
        append_report_section("Quick Audit (core)", ["Attempting to run quick audit..."])
        core.quick_audit_and_llm()
        append_report_section("Quick Audit (note)", ["See console output above for detailed quick audit information."])
    except Exception as e:
        append_report_section("Quick Audit (error)", [f"quick_audit_and_llm() raised: {e}"])

    # 7. Summary
    summary = [
        "Demo completed. Check quarantine/ and logs/ folders.",
        f"Report path: {REPORT}",
        f"Simulated log file: {sim_log_path}"
    ]
    append_report_section("Summary", summary)

    print("\n✅ Full simulation finished.")
    print(f"Report written to: {REPORT}")
    print("Check the quarantine/ and logs/ folders for artifacts.")

if __name__ == "__main__":
    run_full_simulation()
