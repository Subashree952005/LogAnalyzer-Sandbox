import subprocess
import re
import os
from quarantine_utils import quarantine_file

# ✅ Update your ADB path here
ADB_PATH = r'C:\Users\Home\Downloads\platform-tools-latest-windows\platform-tools\adb.exe'

# ✅ Suspicious indicators (rule-less + folder-virus-related)
FOLDER_VIRUS_PATTERNS = [
    r"\.js\b", r"\.vbs\b", r"autorun\.inf", r"suspicious", r"malicious", r"leak", r"unauthorized",
    r"content://.*provider.*(RestrictionPolicy|malicious|unknown)",  # fake providers
    r"null object reference", r"NullPointerException",               # Java-related errors
    r"WakeLock", r"wakelock",                                        # battery-drain attacks
    r"WebView.*loadUrl.*http", r"eval\(",                            # browser abuse
]

def is_suspicious(log_line):
    for pattern in FOLDER_VIRUS_PATTERNS:
        if re.search(pattern, log_line, re.IGNORECASE):
            return True
    return False

def monitor_logs():
    print("📡 Monitoring Android infotainment logs for suspicious behavior...\n")

    try:
        proc = subprocess.Popen(
            [ADB_PATH, 'logcat'],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT
        )

        while True:
            raw_line = proc.stdout.readline()
            if not raw_line:
                break

            try:
                line = raw_line.decode('utf-8', errors='ignore').strip()
            except Exception as decode_err:
                print(f"⚠️ Decode error: {decode_err}")
                continue

            if is_suspicious(line):
                print(f"\n⚠️ Suspicious Behavior Detected:\n📄 Log: {line[:500]}\n")

    except FileNotFoundError:
        print("❌ ADB not found. Please check the ADB_PATH in the script.")
    except KeyboardInterrupt:
        print("🛑 Monitoring stopped by user.")
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
    finally:
        try:
            proc.terminate()
        except:
            pass
def detect_folder_virus(folder_path):
    suspicious_files = []
    for root, dirs, files in os.walk(folder_path):
        for file in files:
            if file.endswith(('.js', '.vbs', '.bat', '.inf', '.exe')):
                suspicious_files.append(os.path.join(root, file))

    for sfile in suspicious_files:
        quarantine_file(sfile)

    return {
        "folder": folder_path,
        "suspicious": bool(suspicious_files),
        "suspicious_files": suspicious_files
    }


if __name__ == "__main__":
    monitor_logs()
