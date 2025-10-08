def explain_with_genai_offline(log_entry):
    if "READ_CONTACTS" in log_entry:
        return "This app attempted to read contact data. Check if it aligns with app functionality."
    elif "gps" in log_entry.lower():
        return "The application is trying to access GPS coordinates. Could indicate location tracking."
    elif "permission" in log_entry.lower():
        return "Permission access log detected. Investigate if unnecessary permissions are requested."
    elif "grantUriPermission" in log_entry.lower():
        return "Temporary URI access granted — may allow sensitive data exposure."
    elif "location" in log_entry.lower():
        return "Location data access detected. Ensure this is expected behavior."
    elif "content://contacts" in log_entry.lower():
        return "Contacts content URI accessed — may imply data scraping or misuse."
    else:
        return "Unrecognized behavior. Further manual inspection required."
