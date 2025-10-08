import os
import datetime
from sandbox_full_isolation import scan_usb_folder, quick_audit, quarantine_file

# -----------------------------
# CONFIGURATION
# -----------------------------
EXAMPLES_DIR = "C:/Users/Home/OneDrive/Desktop/Log analyzer/examples"
QUARANTINE_DIR = "C:/Users/Home/OneDrive/Desktop/Log analyzer/quarantine"
REPORT_FILE = "C:/Users/Home/OneDrive/Desktop/Log analyzer/demo_report.txt"

# -----------------------------
# HELPER FUNCTIONS
# -----------------------------
def create_dummy_files():
    os.makedirs(EXAMPLES_DIR, exist_ok=True)
    dummy_files = ["test_suspicious.apk", "malware.js", "bad_script.sh"]
    for f in dummy_files:
        path = os.path.join(EXAMPLES_DIR, f)
        if not os.path.exists(path):
            with open(path, "w") as file:
                file.write("dummy content")
    print(f"[+] Dummy files created in {EXAMPLES_DIR}")

def log_report(title, content):
    with open(REPORT_FILE, "a") as report:
        report.write(f"\n\n=== {title} ===\n")
        for line in content:
            report.write(f"{line}\n")
    print(f"[+] {title} logged to report.")

# -----------------------------
# DEMO WORKFLOW
# -----------------------------
def run_demo():
    # Clear old report
    if os.path.exists(REPORT_FILE):
        os.remove(REPORT_FILE)
    
    print("[*] Step 1: Creating dummy files for simulation...")
    create_dummy_files()

    print("[*] Step 2: Scanning USB folder for suspicious files...")
    suspicious_files = scan_usb_folder(EXAMPLES_DIR)
    if suspicious_files:
        for file_path in suspicious_files:
            quarantine_file(file_path, QUARANTINE_DIR)
        log_report("USB Scan & Quarantine", suspicious_files)
    else:
        log_report("USB Scan", ["No suspicious files found."])

    print("[*] Step 3: Performing Quick Audit (Permissions & Processes)...")
    audit_results = quick_audit()
    log_report("Quick Audit Summary", audit_results["summary"])
    log_report("Suspicious Processes", audit_results["processes"])
    log_report("GenAI Verdict", [audit_results["verdict"]])

    print(f"✅ Demo completed! Full report generated at: {REPORT_FILE}")

# -----------------------------
# MAIN
# -----------------------------
if __name__ == "__main__":
    run_demo()
