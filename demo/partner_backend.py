"""Another company's SERVER calling SecureBank.
Run: SECUREBANK_API_KEY=sb_... uv run python demo/partner_backend.py"""
import os

import httpx

response = httpx.get(
    os.environ.get("SECUREBANK_URL", "http://localhost:8000") + "/external/v1/transactions/summary",
    headers={"X-API-Key": os.environ["SECUREBANK_API_KEY"]},  # from env/secret manager
    timeout=5,
)
if response.status_code == 429:
    raise SystemExit(f"Rate limited; retry in {response.headers['Retry-After']}s")
response.raise_for_status()
print(response.json())
