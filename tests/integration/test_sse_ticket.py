"""SSE ticket authentication (opt-in ``sse_ticket_enabled``).

Regression: tickets were written to ``SessionRepo`` behind ``hasattr(..., "set")``.
``SessionRepo`` has no ``set`` method, so nothing was stored and every ticket was
rejected; the feature could never work. These tests drive the real Flask app.
"""

from __future__ import annotations

import pytest

from sentrypi.api.auth import AuthService

from test_api import full_access  # tests/ dirs are on sys.path (rootdir prepend)

PASSWORD = "Seed-Password-12345"


@pytest.fixture
def api_with_tickets(settings):
    from sentrypi.app import create_app

    settings = settings.model_copy(update={"sse_ticket_enabled": True})
    app = create_app(settings, simulate=True, scenario=None, notify=False, initial_password=PASSWORD)
    ctx = app.extensions["sentrypi"]
    runner = getattr(ctx, "runner", None)
    if runner is not None:
        runner.stop()
        runner.join(timeout=5)
    try:
        yield app.test_client(), ctx
    finally:
        ctx.stop()


def _service(**kwargs) -> AuthService:
    return AuthService(users=None, sessions=None, secret_key="k" * 40, **kwargs)  # type: ignore[arg-type]


class TestTicketStore:
    def test_ticket_is_unguessable_and_round_trips(self):
        auth = _service()
        ticket = auth.create_sse_ticket("sess-1", now=100.0)
        assert len(ticket) >= 40  # 256-bit urlsafe token
        assert auth.consume_sse_ticket(ticket, now=101.0) == "sess-1"

    def test_ticket_is_single_use_by_default(self):
        auth = _service()
        ticket = auth.create_sse_ticket("sess-1", now=100.0)
        assert auth.consume_sse_ticket(ticket, now=100.0) == "sess-1"
        assert auth.consume_sse_ticket(ticket, now=100.0) is None

    def test_max_uses_is_honoured(self):
        auth = _service(sse_ticket_max_uses=2)
        ticket = auth.create_sse_ticket("sess-1", now=0.0)
        assert auth.consume_sse_ticket(ticket, now=1.0) == "sess-1"
        assert auth.consume_sse_ticket(ticket, now=2.0) == "sess-1"
        assert auth.consume_sse_ticket(ticket, now=3.0) is None

    def test_ticket_expires(self):
        auth = _service(sse_ticket_ttl_s=60)
        ticket = auth.create_sse_ticket("sess-1", now=0.0)
        assert auth.consume_sse_ticket(ticket, now=61.0) is None

    def test_unknown_ticket_is_rejected(self):
        assert _service().consume_sse_ticket("nope") is None

    def test_expired_tickets_are_purged(self):
        auth = _service(sse_ticket_ttl_s=10)
        auth.create_sse_ticket("old", now=0.0)
        auth.create_sse_ticket("new", now=100.0)  # purges the expired one
        assert [r["session_id"] for r in auth._sse_tickets.values()] == ["new"]


class TestTicketOverHttp:
    def test_issued_ticket_opens_the_event_stream_once(self, api_with_tickets):
        client, _ctx = api_with_tickets
        headers = full_access(client)
        issued = client.post("/api/v1/auth/sse-ticket", json={}, headers=headers)
        assert issued.status_code == 200, issued.get_json()
        ticket = issued.get_json()["ticket"]

        # Drop the cookie so the stream can only authenticate with the ticket.
        client.delete_cookie("sentrypi_session")
        first = client.get(f"/api/v1/events/stream?sse_ticket={ticket}", buffered=False)
        assert first.status_code == 200
        assert first.headers["Content-Type"].startswith("text/event-stream")
        first.close()

        replay = client.get(f"/api/v1/events/stream?sse_ticket={ticket}")
        assert replay.status_code == 401
        assert replay.get_json()["error"]["code"] == "sse_ticket_invalid"

    def test_ticket_for_a_revoked_session_is_refused(self, api_with_tickets):
        client, _ctx = api_with_tickets
        headers = full_access(client)
        ticket = client.post("/api/v1/auth/sse-ticket", json={}, headers=headers).get_json()["ticket"]
        assert client.post("/api/v1/auth/logout", json={}, headers=headers).status_code == 200
        client.delete_cookie("sentrypi_session")
        resp = client.get(f"/api/v1/events/stream?sse_ticket={ticket}")
        assert resp.status_code == 401

    def test_ticket_endpoint_is_refused_when_feature_disabled(self, settings):
        from sentrypi.app import create_app

        app = create_app(settings, simulate=True, scenario=None, notify=False, initial_password=PASSWORD)
        ctx = app.extensions["sentrypi"]
        ctx.runner.stop()
        ctx.runner.join(timeout=5)
        try:
            client = app.test_client()
            headers = full_access(client)
            resp = client.post("/api/v1/auth/sse-ticket", json={}, headers=headers)
            assert resp.status_code == 403
            assert resp.get_json()["error"]["code"] == "feature_disabled"
        finally:
            ctx.stop()
