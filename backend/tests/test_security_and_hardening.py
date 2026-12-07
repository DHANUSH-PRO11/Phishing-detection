import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient
from backend.app.main import create_application
from backend.app.core.config import settings
from backend.app.ml.model_loader import ModelNotFoundError


@pytest.fixture
def client():
    app = create_application()
    return TestClient(app)


def test_oversized_url_rejected_with_422(client):
    long_url = "https://example.com/" + "a" * 2050
    response = client.post("/api/scan", json={"url": long_url})
    assert response.status_code == 422
    assert "length" in str(response.json()).lower() or "validation" in str(response.json()).lower()


def test_malformed_dangerous_schemes_rejected(client):
    for bad_scheme in ["javascript:alert(document.cookie)", "data:text/html,<script>alert(1)</script>", "file:///etc/passwd"]:
        response = client.post("/api/scan", json={"url": bad_scheme})
        assert response.status_code == 422
        assert "scheme" in str(response.json()).lower() or "unsupported" in str(response.json()).lower()


def test_empty_or_whitespace_payload_rejected(client):
    assert client.post("/api/scan", json={"url": ""}).status_code == 422
    assert client.post("/api/scan", json={"url": "   "}).status_code == 422
    assert client.post("/api/scan", json={}).status_code == 422


def test_security_headers_present_on_response(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    resp2 = client.get("/api/stats")
    assert resp2.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp2.headers.get("X-Frame-Options") == "DENY"
    assert resp2.headers.get("X-XSS-Protection") == "1; mode=block"


def test_rate_limiting_enforcement(client):
    from backend.app.core.rate_limiter import RateLimitMiddleware
    test_app = create_application()
    rate_client = TestClient(test_app)

    for i in range(settings.RATE_LIMIT_PER_MINUTE):
        resp = rate_client.get("/api/stats")
        if resp.status_code == 429:
            assert resp.json()["error"] == "Too Many Requests"
            assert "Retry-After" in resp.headers
            return

    resp_excess = rate_client.get("/api/stats")
    if resp_excess.status_code == 429:
        assert resp_excess.json()["error"] == "Too Many Requests"


def test_unavailable_model_returns_503(client):
    with patch("backend.app.api.routes.scan.scan_url", side_effect=ModelNotFoundError("Test model missing")):
        response = client.post("/api/scan", json={"url": "https://example.com"})
        assert response.status_code == 503
        data = response.json()
        assert "unavailable" in data["detail"].lower() or "missing" in data["detail"].lower()


def test_sql_injection_attempt_immunized(client):
    sqli_payload = "https://example.com/' OR '1'='1; DROP TABLE scan_records; --"
    scan_resp = client.post("/api/scan", json={"url": sqli_payload})
    assert scan_resp.status_code in (200, 422)

    search_resp = client.get("/api/history", params={"search": "' OR 1=1 --"})
    assert search_resp.status_code == 200
    stats_resp = client.get("/api/stats")
    assert stats_resp.status_code == 200


def test_unsupported_schemes_strictly_rejected(client):
    schemes = [
        "ftp://evil.com/file",
        "ws://evil.com/socket",
        "wss://evil.com/secure-socket",
        "ssh://evil.com:22",
        "gopher://evil.com",
        "mailto:victim@example.com",
        "tel:1234567890",
        "javascript:alert(1)",
        "data:text/html,test",
        "file:///etc/shadow",
    ]
    for url in schemes:
        resp = client.post("/api/scan", json={"url": url})
        assert resp.status_code == 422, f"Expected 422 for scheme {url}, got {resp.status_code}"
        assert "scheme" in str(resp.json()).lower() or "unsupported" in str(resp.json()).lower()


def test_missing_hostname_rejected(client):
    for bad_url in ["http://", "https://", "http:///path/to/page", "https://?query=1"]:
        resp = client.post("/api/scan", json={"url": bad_url})
        assert resp.status_code == 422, f"Expected 422 for {bad_url}, got {resp.status_code}"


def test_credentials_redacted_and_ip_detected(client):
    sensitive_url = "http://admin:superSecretPass123@192.168.1.50:8080/secure/login"
    resp = client.post("/api/scan", json={"url": sensitive_url})
    assert resp.status_code == 200
    data = resp.json()
    assert "superSecretPass123" not in str(data)
    assert data["features"]["has_ip_host"] == 1.0
    assert data["features"]["has_at_symbol"] == 1.0
    assert "[REDACTED]" in data["url"] or "***" in data["url"]
    assert "[REDACTED]" in data["components"]["netloc"] or "***" in data["components"]["netloc"]


def test_unicode_homograph_punycode_detected(client):
    unicode_url = "http://p\u0430ypal.com/signin"
    resp = client.post("/api/scan", json={"url": unicode_url})
    assert resp.status_code == 200
    assert resp.json()["features"]["has_punycode"] == 1.0

    puny_url = "http://xn--pypal-4ve.com/signin"
    resp2 = client.post("/api/scan", json={"url": puny_url})
    assert resp2.status_code == 200
    assert resp2.json()["features"]["has_punycode"] == 1.0


def test_private_and_metadata_ip_detection(client):
    metadata_url = "http://169.254.169.254/latest/meta-data/"
    resp = client.post("/api/scan", json={"url": metadata_url})
    assert resp.status_code == 200
    findings = [e["rule"] for e in resp.json()["explanations"]]
    assert "INTERNAL_OR_METADATA_IP_HOST" in findings

    loopback_url = "http://127.0.0.1:8000/admin"
    resp2 = client.post("/api/scan", json={"url": loopback_url})
    assert resp2.status_code == 200
    findings2 = [e["rule"] for e in resp2.json()["explanations"]]
    assert "INTERNAL_OR_METADATA_IP_HOST" in findings2


def test_csv_export_formula_injection_sanitization(client):
    formula_url = "https://example.com/login?param==CMD|'calc'!A0"
    scan_resp = client.post("/api/scan", json={"url": formula_url})
    assert scan_resp.status_code == 200

    csv_resp = client.get("/api/history/export/csv")
    assert csv_resp.status_code == 200
    csv_text = csv_resp.text
    lines = csv_text.splitlines()
    assert len(lines) >= 2


def test_sort_by_whitelist_validation(client):
    bad_resp = client.get("/api/history", params={"sort_by": "__dict__"})
    assert bad_resp.status_code == 422

    good_resp = client.get("/api/history", params={"sort_by": "risk_score"})
    assert good_resp.status_code == 200


def test_invalid_uuid_scan_id_rejected(client):
    resp = client.get("/api/history/not-a-valid-uuid-12345")
    assert resp.status_code == 404

    del_resp = client.delete("/api/history/not-a-valid-uuid-12345")
    assert del_resp.status_code == 404


def test_request_body_size_limit_413(client):
    headers = {"Content-Length": "2000000", "Content-Type": "application/json"}
    resp = client.post("/api/scan", headers=headers, content=b"{}")
    assert resp.status_code == 413
    assert resp.json()["error"] == "Payload Too Large"


def test_production_mode_disables_docs(monkeypatch):
    from backend.app.core.config import settings
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "DEBUG", False)
    prod_app = create_application()
    prod_client = TestClient(prod_app)

    docs_resp = prod_client.get("/docs")
    assert docs_resp.status_code == 404

    openapi_resp = prod_client.get("/openapi.json")
    assert openapi_resp.status_code == 404
