r"""
sandbox_full_isolation_with_llm.py
Android-Based Sandboxing System for Threat Isolation Using GenAI

Single-file prototype that:
 - interacts with device via adb (install/start/uninstall)
 - collects runtime logs (adb logcat, dumpsys, netstat)
 - heuristic detection for suspicious behaviour
 - optional GenAI/LLM analysis using Hugging Face (flan-t5-base) if installed
 - USB folder scan + quarantine
 - fake data hooks (contacts, GPS/emulator)
 - simple CLI flags for common flows

Usage examples:
  python sandbox_full_isolation_with_llm.py --install examples/test_app.apk --runt 45
  python sandbox_full_isolation_with_llm.py --scanusb "E:\USB_DRIVE"
  python sandbox_full_isolation_with_llm.py --pushfakecontacts fake_data/fake_contacts.csv
  python sandbox_full_isolation_with_llm.py --setfakegps 12.9716 77.5946
"""

import subprocess
import threading
import time
import os
import sys
import shutil
import json
import argparse
import re
from datetime import datetime
from pathlib import Path

# ---------------------------
# Configuration - update as needed
# ---------------------------
ADB_PATH = "C:\\Users\\Home\\Downloads\\platform-tools-latest-windows\\platform-tools\\adb.exe"



WORKDIR = Path.cwd()
LOGS_DIR = WORKDIR / "logs"
QUARANTINE_DIR = WORKDIR / "quarantine"
EXAMPLES_DIR = WORKDIR / "examples"
FAKE_DATA_DIR = WORKDIR / "fake_data"

# make dirs
for d in (LOGS_DIR, QUARANTINE_DIR, EXAMPLES_DIR, FAKE_DATA_DIR):
    d.mkdir(parents=True, exist_ok=True)

# ---------------------------
# Try to load Hugging Face LLM pipeline
# ---------------------------
LLM_PIPELINE = None
LLM_NAME = "google/flan-t5-base"  # change if you have another instruction model

def load_llm_pipeline():
    global LLM_PIPELINE
    try:
        from transformers import pipeline, logging as hf_logging
        hf_logging.set_verbosity_error()
        print("🔄 Attempting to load Hugging Face pipeline (this may download model files)...")
        # text2text-generation so we can send a prompt and get an explanation
        LLM_PIPELINE = pipeline("text2text-generation", model=LLM_NAME)
        print("✅ Hugging Face LLM pipeline loaded.")
    except Exception as e:
        LLM_PIPELINE = None
        print("⚠️ Could not load LLM pipeline (falling back to heuristics).")
        print("   Reason:", str(e))

# attempt load but don't fail if not present
load_llm_pipeline()

# ---------------------------
# Utility: run adb command (uses full path)
# ---------------------------
def run_adb(args_list, capture_output=True, timeout=30):
    cmd = [ADB_PATH] + args_list
    try:
        if capture_output:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)
            return res.stdout.strip(), res.stderr.strip(), res.returncode
        else:
            res = subprocess.run(cmd, timeout=timeout)
            return None, None, res.returncode
    except subprocess.TimeoutExpired:
        return "", "timeout", -1
    except FileNotFoundError as e:
        raise RuntimeError(f"ADB executable not found at {ADB_PATH}. Update ADB_PATH.") from e

# ---------------------------
# Device check
# ---------------------------
def ensure_device_connected():
    out, err, code = run_adb(["devices"])
    if code != 0:
        raise RuntimeError("adb error: " + (err or out))
    lines = [l for l in out.splitlines() if l.strip()]
    # first line usually "List of devices attached"
    devices = []
    for line in lines[1:]:
        if line.strip():
            devices.append(line.strip())
    if not devices:
        raise RuntimeError("No connected Android device found. Enable USB debugging and connect device.")
    # take the first entry (format: <serial>\tdevice)
    first = devices[0].split()
    serial = first[0]
    print("[+] Device connected:", devices[0])
    return serial

# ---------------------------
# Install / uninstall / start app
# ---------------------------
def install_apk(apk_path):
    print(f"[+] Installing APK: {apk_path}")
    # Wrap apk_path in quotes to handle spaces in folder names
    out, err, code = run_adb(["install", "-r", f'"{str(apk_path)}"'])
    if code != 0:
        print("   adb install failed:", out, err)
        raise RuntimeError("Failed to install APK")
    print("[+] Install output:", out)
    return True


def uninstall_package(pkg_name):
    print(f"[+] Uninstalling package: {pkg_name}")
    out, err, code = run_adb(["uninstall", pkg_name])
    print(out, err)
    return code == 0

def start_app(pkg_name):
    # launch via monkey to start main activity without knowing exact activity name
    print(f"[+] Launching app via monkey: {pkg_name}")
    out, err, code = run_adb(["shell", "monkey", "-p", pkg_name, "-c", "android.intent.category.LAUNCHER", "1"])
    print(out, err)
    return code == 0

# ---------------------------
# Log capture: logcat thread, dumpsys, netstat
# ---------------------------
def collect_logcat(output_file, stop_event):
    print("[*] Starting adb logcat ->", output_file)
    with open(output_file, "w", encoding="utf-8", errors="ignore") as fout:
        proc = subprocess.Popen([ADB_PATH, "logcat", "-v", "threadtime"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            while not stop_event.is_set():
                line = proc.stdout.readline()
                if not line:
                    break
                fout.write(line)
                fout.flush()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
    print("[*] Logcat thread ended.")

def capture_dumpsys():
    out, err, code = run_adb(["shell", "dumpsys package --user 0"])
    return out or ""

def capture_netstat():
    out, err, code = run_adb(["shell", "ss -tunap"])
    if not out.strip():
        out, err, code = run_adb(["shell", "netstat -an"])
    return out or ""

# ---------------------------
# Heuristic analysis
# ---------------------------
SUSPICIOUS_KEYWORDS = [
    "getLastKnownLocation", "requestLocationUpdates", "ACCESS_FINE_LOCATION",
    "READ_CONTACTS", "READ_SMS", "RECORD_AUDIO", "RECEIVE_SMS",
    "sendto(", "connect(", "HttpURLConnection", "OkHttp", "Socket",
    "Runtime.exec", "su -c", "DexClassLoader", "exec(", "startService",
    "ContentResolver", "content://contacts", "TelephonyManager"
]

def simple_heuristic_analyze(text):
    score = 0
    reasons = []
    lower = text
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in lower:
            score += 10
            reasons.append(f"Found keyword: {kw}")
    ips = re.findall(r"(?:\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b)", lower)
    for ip in ips:
        if not (ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.")):
            score += 5
            reasons.append(f"External IP contact: {ip}")
    if re.search(r"base64|==|-----BEGIN|BEGIN RSA|BEGIN PRIVATE KEY", lower, re.IGNORECASE):
        score += 5
        reasons.append("Possible encoded/exfiltrated data seen")
    return {"score": score, "reasons": reasons}

# ---------------------------
# GenAI/LLM analysis hook
# ---------------------------
def genai_analyze_text(text):
    """
    If LLM pipeline is loaded, use it to produce an explanation + verdict.
    Otherwise fall back to heuristics.
    Returns: dict {verdict, confidence, explanation}
    """
    heur = simple_heuristic_analyze(text)
    if LLM_PIPELINE:
        try:
            # Build a concise prompt asking for verdict & explanation
            prompt = (
                "You are a mobile security analyst. Given the following device logs and behavior summary, "
                "determine if the behavior is Safe, Possibly Suspicious, or Suspicious. Provide a short verdict, "
                "a numeric confidence (0-100), and a brief explanation of reasons.\n\n"
                f"Data:\n{text}\n\nAnswer in JSON with keys: verdict, confidence, explanation."
            )
            # call pipeline
            out = LLM_PIPELINE(prompt, max_new_tokens=180, do_sample=False)[0].get("generated_text", "")
            # try to extract JSON from LLM output
            # If LLM returns plain text, we fallback to heuristics
            import json as _json
            # attempt to find first { ... } in output
            m = re.search(r"\{.*\}", out, flags=re.DOTALL)
            if m:
                parsed = _json.loads(m.group(0))
                return {"verdict": parsed.get("verdict"), "confidence": parsed.get("confidence"), "explanation": parsed.get("explanation")}
            else:
                # fallback: use heuristics to craft a response
                pass
        except Exception as e:
            print("⚠️ LLM analysis failed, falling back to heuristics. Error:", str(e))
    # Heuristic fallback
    score = heur["score"]
    if score >= 25:
        verdict = "Suspicious"
        confidence = min(95, 40 + score)
    elif score >= 10:
        verdict = "Possibly Suspicious"
        confidence = min(80, 30 + score)
    else:
        verdict = "Safe"
        confidence = max(40, 100 - score)
    explanation = "Heuristic reasons: " + "; ".join(heur["reasons"]) if heur["reasons"] else "No suspicious patterns found by heuristics."
    return {"verdict": verdict, "confidence": confidence, "explanation": explanation}

# ---------------------------
# Fake data helpers
# ---------------------------
def push_fake_contacts(csv_path):
    if not Path(csv_path).exists():
        print("[-] fake contacts file missing:", csv_path)
        return False
    dest = "/sdcard/Download/fake_contacts.csv"
    out, err, code = run_adb(["push", str(csv_path), dest])
    print("[*] Pushed fake contacts file:", out or err)
    # Note: auto-inserting into Contacts DB may require extra steps/permissions
    return code == 0

def set_fake_gps(lat, lon):
    # emulator-specific approach
    out, err, code = run_adb(["emu", "geo", "fix", str(lon), str(lat)])
    if code == 0:
        print("[*] Emulator GPS set to:", lat, lon)
    else:
        print("[-] Could not set GPS. If using a real device, use mock location app or emulator.")
    return code == 0

# ---------------------------
# USB folder scan
# ---------------------------
def scan_usb_folder(folder_path):
    suspicious = []
    p = Path(folder_path)
    if not p.exists():
        print("[-] Provided USB path does not exist:", folder_path)
        return suspicious
    for root, _, files in os.walk(folder_path):
        for fname in files:
            path = Path(root) / fname
            low = fname.lower()
            if low.endswith((".sh", ".exe", ".bat", ".js", ".vbs", ".ps1", ".jar", ".apk")):
                suspicious.append(str(path))
            if fname.startswith(".") or fname.count(".") > 1:
                suspicious.append(str(path))
    return suspicious

def quarantine_file(path):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    dest = QUARANTINE_DIR / f"quarantine_{ts}_{Path(path).name}"
    try:
        shutil.copy2(path, dest)
        with open(QUARANTINE_DIR / "quarantine_report.txt", "a", encoding="utf-8") as f:
            f.write(f"{datetime.now().isoformat()} - Quarantined {path}\n")
        print("[!] Quarantined:", dest)
        return dest
    except Exception as e:
        print("[-] Quarantine failed:", e)
        return None

# ---------------------------
# Main flow to analyze an APK installation/run
# ---------------------------
def analyze_installed_app_flow(apk_path=None, pkg_name=None, run_time=30):
    serial = ensure_device_connected()
    installed = False
    if apk_path:
        install_apk(apk_path)
        installed = True

    # try to auto-detect package name if not provided (optional)
    if not pkg_name and apk_path:
        try:
            # requires aapt on PATH to work; optional
            aapt_proc = shutil.which("aapt")
            if aapt_proc:
                outp = subprocess.run(["aapt", "dump", "badging", str(apk_path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                m = re.search(r"package: name='([^']+)'", outp.stdout or "")
                if m:
                    pkg_name = m.group(1)
        except Exception:
            pkg_name = None

    if not pkg_name:
        print("[!] Package name not provided or discovered. Launch the app manually or provide --pkg.")
    else:
        start_app(pkg_name)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = LOGS_DIR / f"log_{pkg_name or 'unknown'}_{ts}.txt"
    stop_event = threading.Event()
    collector = threading.Thread(target=collect_logcat, args=(str(log_file), stop_event), daemon=True)
    collector.start()

    print(f"[*] Running app for {run_time} seconds (collecting logs)...")
    time.sleep(run_time)

    # stop log collect
    stop_event.set()
    collector.join(timeout=5)

    dumpsys = capture_dumpsys()
    netstat = capture_netstat()
    with open(LOGS_DIR / f"dumpsys_{ts}.txt", "w", encoding="utf-8") as f:
        f.write(dumpsys)
    with open(LOGS_DIR / f"netstat_{ts}.txt", "w", encoding="utf-8") as f:
        f.write(netstat)

    # read collected log
    try:
        log_text = Path(log_file).read_text(encoding="utf-8", errors="ignore")
    except Exception:
        log_text = ""

    combined_text = (log_text or "") + "\n\nDUMPSYS:\n" + (dumpsys or "") + "\n\nNETSTAT:\n" + (netstat or "")

    heur = simple_heuristic_analyze(combined_text)
    print("[*] Heuristic score:", heur["score"], "reasons:", heur["reasons"])

    genai_result = genai_analyze_text(combined_text)
    print("[*] GenAI verdict:", genai_result.get("verdict"), "| confidence:", genai_result.get("confidence"))
    print("[*] Explanation:", genai_result.get("explanation"))

    if genai_result.get("verdict") in ("Suspicious", "Possibly Suspicious"):
        print("[!] App flagged. Taking quarantine actions.")
        if apk_path and Path(apk_path).exists():
            quarantine_file(apk_path)
        if pkg_name:
            uninstall_package(pkg_name)
        return {"verdict": genai_result, "heuristics": heur, "logs": str(log_file)}
    else:
        print("[+] App looks safe under current checks.")
        return {"verdict": genai_result, "heuristics": heur, "logs": str(log_file)}

# ---------------------------
# Small system checks (installed apps, perms, files, processes, network) - quick audit
# ---------------------------
def quick_audit_and_llm():
    ensure_device_connected()
    # 1. installed packages
    out, err, _ = run_adb(["shell", "pm", "list", "packages"])
    pkgs = out.splitlines() if out else []
    suspicious_apps = [p for p in pkgs if any(term in p.lower() for term in ("spy","hack","trojan","malicious"))]

    # 2. dump permissions (dumpsys)
    perm_out = capture_dumpsys()
    dangerous_perms = ['RECORD_AUDIO', 'READ_SMS', 'SEND_SMS', 'READ_CONTACTS', 'SYSTEM_ALERT_WINDOW']
    abused_perms = [line for line in perm_out.splitlines() if any(p in line for p in dangerous_perms)]

    # 3. suspicious files on sdcard
    file_out, _, _ = run_adb(["shell", "ls", "/sdcard"])
    suspicious_files = [f for f in (file_out.splitlines() if file_out else []) if f.lower().endswith(('.js', '.sh', '.exe', '.bat', '.vbs'))]

    # 4. processes
    proc_out, _, _ = run_adb(["shell", "ps", "-A"])
    suspicious_procs = [l for l in (proc_out.splitlines() if proc_out else []) if any(x in l for x in ("su","sh","root"))]

    # 5. netstat
    net_out = capture_netstat()
    network_alert = False
    if "tcp6" in (net_out or ""):
        network_alert = True

    # craft summary
    summary_parts = []
    if suspicious_apps:
        summary_parts.append(f"Suspicious packages: {suspicious_apps[:10]}")
    if abused_perms:
        summary_parts.append(f"Suspicious perms lines sample: {abused_perms[:5]}")
    if suspicious_files:
        summary_parts.append(f"Suspicious files on sdcard: {suspicious_files[:10]}")
    if suspicious_procs:
        summary_parts.append(f"Suspicious processes: {suspicious_procs[:5]}")
    if network_alert:
        summary_parts.append("Unusual network entries (tcp6) found in netstat.")

    summary = "\n".join(summary_parts) if summary_parts else "Quick audit: No obvious issues found."

    print("🧾 Quick audit summary:\n", summary)
    print("\n🧠 Asking GenAI for analysis...")
    result = genai_analyze_text(summary)
    print("\n🤖 LLM Threat Explanation:\n", result.get("explanation"))
    print("Verdict:", result.get("verdict"), "| Confidence:", result.get("confidence"))

# ---------------------------
# CLI and main
# ---------------------------
def main():
    parser = argparse.ArgumentParser(description="Android sandbox+LLM threat isolation prototype")
    parser.add_argument("--install", "-i", help="APK path to install and analyze", type=str)
    parser.add_argument("--pkg", "-p", help="Package name (if known)", type=str)
    parser.add_argument("--runt", "-t", help="Run time in seconds while monitoring", type=int, default=30)
    parser.add_argument("--scanusb", help="Scan a host folder (USB mount) for suspicious files", type=str)
    parser.add_argument("--pushfakecontacts", help="Push fake contacts CSV to device (path)", type=str)
    parser.add_argument("--setfakegps", help="Set fake GPS (lat lon) - emulator only", nargs=2, type=float)
    parser.add_argument("--quickaudit", help="Run a quick audit (installed pkgs, perms, files, processes, netstat)", action="store_true")
    args = parser.parse_args()

    try:
        if args.scanusb:
            print("[*] Scanning USB folder:", args.scanusb)
            items = scan_usb_folder(args.scanusb)
            if items:
                print("[!] Suspicious items found:")
                for it in items:
                    print("   ", it)
                    if it.lower().endswith(".apk"):
                        quarantine_file(it)
                return
            else:
                print("[+] No suspicious files found in USB folder.")
                return

        if args.pushfakecontacts:
            push_fake_contacts(args.pushfakecontacts)
            return

        if args.setfakegps:
            lat, lon = args.setfakegps
            set_fake_gps(lat, lon)
            return

        if args.quickaudit:
            quick_audit_and_llm()
            return
        
        if args.install:
            apk_path = Path(args.install)
            if not apk_path.exists():
               print(f"[ERROR] APK file does not exist: {apk_path}")
               print("Please place a valid APK in the examples folder or provide a correct path.")
               return
            res = analyze_installed_app_flow(apk_path=str(apk_path), pkg_name=args.pkg, run_time=args.runt)
            print("\n=== Analysis result ===")
            print(json.dumps(res, indent=2))
            return


        # default: show help
        parser.print_help()
    except Exception as e:
        print("[ERROR]", str(e))
        sys.exit(1)

if __name__ == "__main__":
    main()
