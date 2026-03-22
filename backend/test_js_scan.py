import requests
import json

url = "http://localhost:8000/scan"
payload = {
    "code_snippet": """
const apiKey = "12345-ABCDE-67890-SECRET";
function process(data) {
    eval(data);
}
""",
    "language": "javascript",
    "include_explanation": True
}

try:
    response = requests.post(url, json=payload)
    print(f"Status: {response.status_code}")
    print("Response Data:")
    print(json.dumps(response.json(), indent=2))
except Exception as e:
    print(f"Error: {e}")
