import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"


def check_ip(ip_address):
    url = f"{BASE_URL}/ip_addresses/{ip_address}"

    headers = {
        "x-apikey": API_KEY,
        "accept": "application/json"
    }

    response = requests.get(
        url,
        headers=headers,
        timeout=15
    )

    if response.status_code == 200:
        return response.json()

    return {
        "error": f"VirusTotal returned HTTP {response.status_code}"
    }


# What this code does:
# - Loads your API key from .env.
# - Sends an IP address to VirusTotal.
# - Retrieves intelligence in JSON format.
# - Returns an error if the request fails.