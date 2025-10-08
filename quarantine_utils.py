import os
import shutil

QUARANTINE_FOLDER = "quarantine"

def quarantine_file(file_path):
    if not os.path.exists(QUARANTINE_FOLDER):
        os.makedirs(QUARANTINE_FOLDER)

    try:
        base = os.path.basename(file_path)
        dest = os.path.join(QUARANTINE_FOLDER, base)
        shutil.move(file_path, dest)
        print(f"✅ Quarantined: {file_path}")
    except Exception as e:
        print(f"❌ Error quarantining {file_path}: {e}")
