import json
import sys
from pathlib import Path

import jwt
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import auth
from app.database import init_db
from app.main import app
from app.services.dpi_runner import ANALYSIS_CACHE


def _make_token(sub: str, email: str, secret: str = "unit-test-jwt-secret-with-32-bytes") -> str:
    return jwt.encode({"sub": sub, "email": email, "role": "authenticated"}, secret, algorithm="HS256")


def test_decode_token_rejects_unverified_when_disabled(monkeypatch):
    monkeypatch.setattr(auth, "SUPABASE_JWT_SECRET", "")
    monkeypatch.setattr(auth, "ALLOW_UNVERIFIED_JWT", False)
    token = _make_token("user-1", "a@example.com")
    assert auth.decode_token(token) is None


def test_multi_tenant_capture_and_rule_isolation(monkeypatch):
    secret = "unit-test-jwt-secret-with-32-bytes"
    monkeypatch.setattr(auth, "SUPABASE_JWT_SECRET", secret)
    init_db()

    token_alice = _make_token("user-alice", "alice@example.com", secret)
    token_bob = _make_token("user-bob", "bob@example.com", secret)
    headers_alice = {"Authorization": f"Bearer {token_alice}"}
    headers_bob = {"Authorization": f"Bearer {token_bob}"}

    with TestClient(app) as client:
        # Alice creates a private rule
        r_rule = client.post(
            "/api/rules",
            json={"type": "ip", "value": "10.1.2.3", "action": "drop", "enabled": True},
            headers=headers_alice,
        )
        assert r_rule.status_code == 200
        rule_id = r_rule.json()["id"]

        # Bob cannot toggle or delete Alice's rule
        assert client.patch(f"/api/rules/{rule_id}/toggle", headers=headers_bob).status_code == 403
        assert client.delete(f"/api/rules/{rule_id}", headers=headers_bob).status_code == 403

        # Cleanup by Alice succeeds
        assert client.delete(f"/api/rules/{rule_id}", headers=headers_alice).status_code == 200


def test_stateless_db_fallback_after_cache_clear(monkeypatch):
    secret = "unit-test-jwt-secret-with-32-bytes"
    monkeypatch.setattr(auth, "SUPABASE_JWT_SECRET", secret)
    init_db()

    token_alice = _make_token("user-alice", "alice@example.com", secret)
    token_bob = _make_token("user-bob", "bob@example.com", secret)
    headers_alice = {"Authorization": f"Bearer {token_alice}"}
    headers_bob = {"Authorization": f"Bearer {token_bob}"}

    with TestClient(app) as client:
        r_sample = client.post(
            "/api/analyze/sample",
            data={"rules_json": json.dumps([{"id": "yt", "type": "app", "value": "YouTube", "enabled": True}])},
            headers=headers_alice,
        )
        assert r_sample.status_code == 200
        analysis_id = r_sample.json()["analysis_id"]

        # Simulate worker restart / empty in-memory cache
        ANALYSIS_CACHE.clear()

        # Bob cannot inspect or refilter Alice's private capture
        assert client.get(f"/api/analyze/session/{analysis_id}", headers=headers_bob).status_code == 403
        assert client.get(f"/api/packets?analysis_id={analysis_id}", headers=headers_bob).status_code == 403

        # Alice can inspect packets & refilter purely from DB + disk fallback
        r_pkts = client.get(f"/api/packets?analysis_id={analysis_id}&limit=5", headers=headers_alice)
        assert r_pkts.status_code == 200
        assert len(r_pkts.json()["packets"]) == 5

        r_refilter = client.post(
            "/api/analyze/refilter",
            data={"analysis_id": analysis_id, "rules_json": "[]"},
            headers=headers_alice,
        )
        assert r_refilter.status_code == 200
        assert r_refilter.json()["summary"]["dropped"] == 0

        # Cleanup
        assert client.delete(f"/api/analyze/session/{analysis_id}", headers=headers_alice).status_code == 200
