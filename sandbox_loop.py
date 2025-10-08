import subprocess
from hf_llm import hf_genai

# ✅ Use your real ADB path
ADB_PATH = r"C:\Users\Home\Downloads\platform-tools-latest-windows\adb.exe"

SUSPICIOUS_KEYWORDS = [
    "WakeLock", "unauthorized", "leak", "failed", "malicious", "suspicious", "exception",
    "AOD_DRAW", "autorun.inf", ".js", "javascript:", "<script>", "hidden file", 
    "file://", "content://", "exploit", "payload"
]

def is_suspicious(log_line):
    return any(keyword.lower() in log_line.lower() for keyword in SUSPICIOUS_KEYWORDS)

def monitor_logs():
    print("📡 Monitoring device logs in real-time...")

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
                trimmed_log = line[:500]
                print(f"\n⚠️ Suspicious Behavior Detected:")
                print(f"📄 Log: {trimmed_log}")
                print("🧠 Analyzing with Hugging Face model...")
                insight = hf_genai(f"Please analyze this Android log for potential threats or misbehavior:\n{trimmed_log}")
                print(f"🤖 GenAI Insight: {insight}\n")

    except FileNotFoundError:
        print("❌ ADB not found. Please check ADB_PATH.")
    except KeyboardInterrupt:
        print("🛑 Monitoring stopped by user.")
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
    finally:
        try:
            proc.terminate()
        except:
            pass

def check_installed_apps():
    print("📱 Checking installed Android apps...")
    try:
        cmd = [ADB_PATH, "shell", "pm", "list", "packages"]
        output = subprocess.check_output(cmd).decode()
        packages = [line.replace("package:", "").strip() for line in output.splitlines()]
        
        suspicious = [pkg for pkg in packages if "spy" in pkg or "monitor" in pkg]
        
        if suspicious:
            print("🚨 Suspicious Android apps found:")
            for s in suspicious:
                print("  -", s)
        else:
            print("✅ No suspicious apps detected.")
    except Exception as e:
        print("⚠️ App scan error:", e)

if __name__ == "__main__":
    check_installed_apps()
    monitor_logs()
