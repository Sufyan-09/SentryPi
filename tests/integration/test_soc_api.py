"""SOC view API: Professional-mode only, counters, search filters, rule catalogue."""

from __future__ import annotations

from tests.integration.test_api import api, full_access  # noqa: F401 - fixture reuse

from sentrypi.core.models import Alert, Detection, Severity


def _seed(ctx) -> float:
    now = ctx.clock.now()
    rows = [
        ("al-a", now - 30, Severity.CRITICAL, "snort", "1:1000030", "SENTRYPI Log4Shell exploit attempt", "cam"),
        ("al-b", now - 90, Severity.HIGH, "rules", "SR-09", "Outbound port scan on plug", "plug"),
        ("al-c", now - 400, Severity.MEDIUM, "rules", "SR-14", "Cleartext protocol on tv", "tv"),
        ("al-d", now - 7200, Severity.LOW, "rules", "SR-16", "Device goes silent on tv", "tv"),
    ]
    for alert_id, ts, sev, source, rule, title, device in rows:
        alert = Alert(
            alert_id=alert_id, ts=ts, severity=sev, title=title, source=source,
            device_id=f"dev-{device}", device_name=device, rule_id=rule,
            evidence={"dst_ip": "198.51.100.7"},
        )
        # Through the pipeline, as a real alert would arrive, so it gets its category.
        ctx.pipeline.submit(Detection(alert=alert, dedup_key=alert_id), now=ts, cooldown_s=0)
    return now


def _pro(client):
    headers = full_access(client)
    assert client.post("/api/v1/settings/mode", json={"mode": "pro"}, headers=headers).status_code == 200
    return headers


def test_soc_refuses_home_mode(api):  # noqa: F811
    client, _ctx = api
    headers = full_access(client)
    for path in ("/api/v1/soc/overview", "/api/v1/soc/alerts", "/api/v1/soc/rules"):
        resp = client.get(path, headers=headers)
        assert resp.status_code == 403, path
        assert resp.get_json()["error"]["code"] == "pro_mode_required"


def test_soc_requires_login(api):  # noqa: F811
    client, _ctx = api
    assert client.get("/api/v1/soc/overview").status_code == 401


def test_overview_counts_and_timeline(api):  # noqa: F811
    client, ctx = api
    headers = _pro(client)
    _seed(ctx)
    body = client.get("/api/v1/soc/overview?window=1h", headers=headers).get_json()
    assert body["by_severity"]["critical"] == 1
    assert body["by_severity"]["low"] == 0  # 2 hours old: outside the window
    assert body["total"] == 3
    assert body["last_5m"] == 2
    assert body["by_source"] == {"rules": 2, "snort": 1}
    assert body["by_category"]["exploitation"] == 1
    assert body["by_category"]["reconnaissance"] == 1
    timeline = body["timeline"]
    assert timeline["bucket_s"] == 60 and len(timeline["series"]["critical"]) == 60
    assert sum(timeline["series"]["critical"]) == 1
    assert timeline["series"]["critical"][-1] == 1  # 30 s ago: the newest bar
    assert sum(timeline["series"]["other"]) == 1
    assert body["top_rules"][0]["count"] == 1
    assert {s["id"] for s in body["sensors"]} >= {"rules", "snort", "suricata", "zeek"}
    day = client.get("/api/v1/soc/overview?window=24h", headers=headers).get_json()
    assert day["total"] == 4
    assert client.get("/api/v1/soc/overview?window=2y", headers=headers).status_code == 400


def test_alert_search_filters(api):  # noqa: F811
    client, ctx = api
    headers = _pro(client)
    now = _seed(ctx)

    def ids(query: str) -> list[str]:
        resp = client.get(f"/api/v1/soc/alerts?{query}", headers=headers)
        assert resp.status_code == 200, resp.get_json()
        return [a["alert_id"] for a in resp.get_json() if a["alert_id"].startswith("al-")]

    assert ids("") == ["al-a", "al-b", "al-c", "al-d"]
    assert ids("min_severity=high") == ["al-a", "al-b"]
    assert ids("source=snort") == ["al-a"]
    assert ids("category=reconnaissance") == ["al-b"]
    assert ids("q=tv") == ["al-c", "al-d"]
    assert ids("q=100%25") == []  # a literal % is not a wildcard
    assert ids("rule_id=SR-14") == ["al-c"]
    assert ids(f"since={now - 100}") == ["al-a", "al-b"]
    assert ids(f"before={now - 100}&limit=1") == ["al-c"]
    client.post("/api/v1/alerts/al-b/status", json={"status": "resolved"}, headers=headers)
    assert ids("status=open") == ["al-a", "al-c", "al-d"]
    assert ids("status=resolved") == ["al-b"]
    first = client.get("/api/v1/soc/alerts?source=snort", headers=headers).get_json()[0]
    assert first["mitre"] == ["T1190"]  # from the catalogue, Snort output has none
    assert first["evidence"]["soc_category"] == "exploitation"
    for bad in ("min_severity=urgent", "status=bogus", "category=x", "limit=0", "since=abc", "source=a;b"):
        assert client.get(f"/api/v1/soc/alerts?{bad}", headers=headers).status_code == 400, bad


def test_rule_catalogue_with_hits(api):  # noqa: F811
    client, ctx = api
    headers = _pro(client)
    _seed(ctx)
    body = client.get("/api/v1/soc/rules", headers=headers).get_json()
    rules = {r["rule_id"]: r for r in body["rules"]}
    assert len(rules) == len(ctx.rules.specs) + len(ctx.soc_catalog.snort_rules)
    assert rules["1:1000030"]["hits_24h"] == 1
    assert rules["1:1000030"]["state"] == "off"  # Snort is not enabled in tests
    assert rules["1:1000030"]["mitre_detail"][0]["tactic"] == "Initial Access"
    assert rules["SR-16"]["hits_24h"] == 1 and rules["SR-16"]["hits_7d"] == 1
    assert "exploitation" in body["categories"]


def test_attack_matrix_and_technique(api):  # noqa: F811
    client, ctx = api
    _seed(ctx)
    headers = _pro(client)
    resp = client.get("/api/v1/soc/attack", headers=headers)
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["detected"] > 10 and body["library"]["techniques"] > 700
    cells = {t["id"]: t for col in body["matrix"] for t in col["techniques"]}
    assert cells["T1190"]["hits_7d"] >= 1, "the seeded Log4Shell alert counts"
    assert any(r["rule_id"] == "1:1000030" for r in cells["T1190"]["rules"])
    ics = client.get("/api/v1/soc/attack?domain=ics", headers=headers).get_json()
    assert ics["domain"] == "ics" and ics["detected"] >= 5
    assert client.get("/api/v1/soc/attack?domain=mobile", headers=headers).status_code == 400

    tech = client.get("/api/v1/soc/attack/T1190", headers=headers).get_json()
    assert tech["name"] == "Exploit Public-Facing Application"
    assert tech["recent_alerts"] and tech["rules"] and tech["mitigations"]
    assert client.get("/api/v1/soc/attack/T9999", headers=headers).status_code == 404
    assert client.get("/api/v1/soc/attack/drop%20table", headers=headers).status_code == 400

    found = client.get("/api/v1/soc/alerts?technique=T1190", headers=headers).get_json()
    assert [a["alert_id"] for a in found] == ["al-a"]
    assert client.get("/api/v1/soc/alerts?technique=x", headers=headers).status_code == 400


def test_attack_refuses_home_mode(api):  # noqa: F811
    client, _ctx = api
    headers = full_access(client)
    assert client.get("/api/v1/soc/attack", headers=headers).status_code == 403
    assert client.get("/api/v1/soc/attack/T1110", headers=headers).status_code == 403
