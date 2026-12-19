"""Hindsight REST adapter based on the official retain/recall HTTP API."""
from urllib.parse import quote
import httpx
from config import settings

class HindsightError(RuntimeError):
    def __init__(self, message, status_code=None):
        super().__init__(message); self.status_code = status_code

class HindsightClient:
    def __init__(self, base_url=None, api_key=None, bank_id=None, timeout=None, api_prefix=None):
        self.base_url = (base_url or settings.hindsight_base_url).rstrip("/")
        self.api_key = settings.hindsight_api_key if api_key is None else api_key
        self.bank_id = settings.hindsight_bank_id if bank_id is None else bank_id
        self.timeout = timeout or settings.hindsight_timeout_seconds
        self.prefix = (api_prefix or settings.hindsight_api_prefix).strip("/")

    @property
    def configured(self): return bool(settings.hindsight_enabled and self.base_url and self.bank_id and (self.api_key or not settings.hindsight_auth_required))

    def _request(self, method, path, payload=None):
        if not self.configured: raise HindsightError("Hindsight is not configured. Set server URL, API key and bank ID.")
        url = f"{self.base_url}/{self.prefix}/banks/{quote(self.bank_id, safe='')}/{path.lstrip('/')}"
        headers = {"Content-Type": "application/json"}
        if self.api_key: headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            response = httpx.request(method, url, headers=headers, json=payload, timeout=self.timeout)
        except httpx.TimeoutException as exc: raise HindsightError("Hindsight request timed out.") from exc
        except httpx.RequestError as exc: raise HindsightError(f"Hindsight network error: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            safe = {401: "Hindsight authentication failed (401). Check the API key.",
                    402: "Hindsight reports insufficient credits (402).", 404: "Hindsight bank or endpoint was not found (404).",
                    422: "Hindsight rejected the request schema (422)."}.get(response.status_code, f"Hindsight returned HTTP {response.status_code}.")
            raise HindsightError(safe, response.status_code)
        try: return response.json()
        except ValueError: return {"raw_response": response.text[:500]}

    def health(self):
        if not self.configured:
            return {"connected": False, "state": "not_configured", "message": "Set HINDSIGHT_BASE_URL, HINDSIGHT_API_KEY and HINDSIGHT_BANK_ID."}
        try:
            # A read-only recall request verifies URL, auth, bank access and API availability.
            result = self._request("POST", "memories/recall", {"query": "MEMORYSHIELD X connection diagnostic", "budget": "low", "max_tokens": 64})
            return {"connected": True, "state": "connected", "message": "Authenticated recall request succeeded.", "result": result}
        except HindsightError as exc:
            return {"connected": False, "state": "error", "message": str(exc), "status_code": exc.status_code}

    def retain(self, content, document_id, context=None, timestamp=None):
        item = {"content": content, "document_id": document_id}
        if context: item["context"] = context
        if timestamp: item["timestamp"] = timestamp
        return self._request("POST", "memories", {"items": [item], "async": False})

    def recall(self, query, budget="mid", max_tokens=2048):
        return self._request("POST", "memories/recall", {"query": query, "budget": budget, "max_tokens": max_tokens})
