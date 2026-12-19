import httpx
from hindsight_client import HindsightClient, HindsightError

def test_hindsight_disconnected_without_explicit_enable(monkeypatch):
    from dataclasses import replace
    import hindsight_client as hc
    monkeypatch.setattr(hc,"settings",replace(hc.settings,hindsight_enabled=False))
    client=HindsightClient(base_url="http://localhost:8888",api_key="key",bank_id="bank")
    assert client.health()["state"]=="not_configured"

def test_retain_uses_documented_path_and_bearer(monkeypatch):
    from dataclasses import replace
    import hindsight_client as hc
    monkeypatch.setattr(hc,"settings",replace(hc.settings,hindsight_enabled=True))
    seen={}
    class Response:
        status_code=200
        def json(self): return {"success":True,"items_count":1}
    def fake_request(method,url,headers,json,timeout):
        seen.update(method=method,url=url,headers=headers,payload=json)
        return Response()
    monkeypatch.setattr(httpx,"request",fake_request)
    client=HindsightClient(base_url="https://hindsight.example",api_key="secret",bank_id="demo")
    result=client.retain("hello","memoryshield-4")
    assert result["success"]
    assert seen["url"]=="https://hindsight.example/v1/default/banks/demo/memories"
    assert seen["headers"]["Authorization"]=="Bearer secret"
    assert seen["payload"]["items"][0]["document_id"]=="memoryshield-4"

def test_hindsight_auth_error_is_sanitized(monkeypatch):
    from dataclasses import replace
    import hindsight_client as hc
    monkeypatch.setattr(hc,"settings",replace(hc.settings,hindsight_enabled=True))
    class Response:
        status_code=401
        text="secret details"
    monkeypatch.setattr(httpx,"request",lambda *a,**k:Response())
    client=HindsightClient(base_url="https://hindsight.example",api_key="bad",bank_id="demo")
    try:
        client.recall("hello")
        assert False,"Expected HindsightError"
    except HindsightError as exc:
        assert "authentication failed" in str(exc)
        assert "secret details" not in str(exc)
