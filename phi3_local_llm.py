import requests

def analyze_with_phi3(prompt):
    try:
        response = requests.post(
            'http://localhost:11434/api/generate',
            json={
                'model': 'mistral:instruct',   # ✅ You can change this to 'phi3:mini' or others
                'prompt': prompt,
                'stream': False
            },
            timeout=20
        )

        if response.status_code == 200:
            result = response.json()
            return result.get('response', '🤖 No response from Mistral.')
        else:
            return f"⚠️ Mistral error: HTTP {response.status_code}"

    except requests.exceptions.Timeout:
        return "⚠️ Mistral request timed out."
    except Exception as e:
        return f"⚠️ Error: {str(e)}"


