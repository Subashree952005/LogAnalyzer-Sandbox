# LogAnalyzer-Sandbox

**Python + AI + System-level Cybersecurity Sandbox**  
An enterprise-style sandbox simulator for testing Android APKs, USB folders, fake contacts, and logs with AI-powered threat analysis.

---

## **Project Structure**
og Analyzer/
│ detector_only.py
│ enterprise_demo_report.txt
│ hf_llm.py
│ phi3_local_llm.py
│ quarantine_utils.py
│ requirements.txt
│ sandbox_demo.py
│ sandbox_full_isolation.py
│ sandbox_full_simulate.py
│ sandbox_loop.py
│ sandbox_output.txt
│ threat_report.txt
│
├── examples/
│ bad_script.sh
│ demo_malicious.apk
│ demo_payload.js
│ demo_startup.sh
│ malware.js
│ test_suspicious.apk
│
├── fake_data/
│ fake_contacts.csv
│
├── logs/
│ sample_behavior.txt
│ sim_log_YYYYMMDD_HHMMSS.txt
│
├── models/
│ local_model.py
│ pycache/
│
├── quarantine/
│ quarantine_*.apk/.js/.sh
│ quarantine_report.txt
│
└── pycache/

## Requirements

Python 3.10+
pip install -r requirements.txt

### Run USB/Folder Scan
python sandbox_full_isolation.py --scanusb "C:/path/to/folder"

### Quick Audit (Permissions & Processes)
python sandbox_full_isolation.py --quickaudit

### Full Enterprise Simulation (No real device needed)
python sandbox_full_simulate.py

## Features
-  **USB / Folder Scan:** Detects suspicious files like `.apk`, `.js`, `.sh` and quarantines them.
-  **Quick Audit:** Analyzes device permissions and running processes to flag potentially malicious activity.
-  **AI-powered Analysis:** Uses Hugging Face / local LLM to provide threat explanations and verdicts.
-  **Quarantine System:** Safely isolates suspicious files with timestamped names.
-  **Simulated Enterprise Sandbox:** Run full system simulations without a real device, including fake contacts, GPS, and network activity.
-  **Detailed Logs:** Generates logs for all operations to track scanning and AI analysis results.
-  **Modular Python Scripts:** Easily extendable scripts for real-time monitoring, scanning, and AI threat detection.


## License

This project is licensed under the **MIT License**.  

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

- The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
- THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.


