"""M01 / core — configuration and identifiers."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sentrypi.core.ids import normalise_ip, normalise_mac, oui, redact, stable_id, topic_hash
from sentrypi.settings import Settings


class TestSettings:
    def test_t_cf_01_prod_rejects_default_secret(self, tmp_path):
        """T-CF-01: the app refuses to start rather than running insecurely."""
        with pytest.raises(ValidationError) as excinfo:
            Settings(
                data_dir=tmp_path, db_path=tmp_path / "x.db",
                env="prod", secret_key="change-me-dev-only",
            )
        assert "SECRET_KEY" in str(excinfo.value)

    def test_t_cf_01_bad_log_level_is_rejected(self, tmp_path):
        with pytest.raises(ValidationError):
            Settings(data_dir=tmp_path, db_path=tmp_path / "x.db", log_level="chatty")

    def test_grace_windows_must_be_ordered(self, tmp_path):
        with pytest.raises(Exception) as excinfo:
            Settings(
                data_dir=tmp_path, db_path=tmp_path / "x.db",
                grace_listen_h=72, grace_review_h=24, grace_fragile_h=48,
            )
        assert "grace windows" in str(excinfo.value)

    def test_disk_thresholds_must_be_ordered(self, tmp_path):
        with pytest.raises(ValidationError):
            Settings(data_dir=tmp_path, db_path=tmp_path / "x.db", disk_warn_pct=95, disk_prune_pct=80)

    def test_defaults_match_the_report(self, tmp_path):
        s = Settings(data_dir=tmp_path, db_path=tmp_path / "x.db")
        assert (s.grace_listen_h, s.grace_review_h, s.grace_fragile_h) == (24, 48, 72)
        assert s.bridge_watchdog_s == 90
        assert s.jwt_access_min == 15
        assert s.retention_days == 30
        assert (s.disk_warn_pct, s.disk_prune_pct) == (80, 90)

    def test_hardware_profile_is_loaded_for_each_mode(self, tmp_path, config_dir):
        dev = Settings(data_dir=tmp_path, db_path=tmp_path / "x.db", hal="mock", config_dir=config_dir)
        assert dev.hardware_profile()["profile"] == "dev"
        pi = Settings(data_dir=tmp_path, db_path=tmp_path / "x.db", hal="real",
                      env="prod", secret_key="a-real-secret-key-value-for-hs256", config_dir=config_dir)
        profile = pi.hardware_profile()
        assert profile["profile"] == "pi5"
        assert profile["bridge"]["watchdog_s"] == 90

    def test_ensure_dirs_creates_the_data_layout(self, tmp_path):
        s = Settings(data_dir=tmp_path / "data", db_path=tmp_path / "data" / "x.db")
        s.ensure_dirs()
        for sub in ("models", "scenarios", "pcaps", "logs"):
            assert (s.data_dir / sub).is_dir()


class TestIdentifiers:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("b8:27:eb:11:22:33", "B8:27:EB:11:22:33"),
            ("B8-27-EB-11-22-33", "B8:27:EB:11:22:33"),
            ("b827.eb11.2233", "B8:27:EB:11:22:33"),
            ("b827eb112233", "B8:27:EB:11:22:33"),
        ],
    )
    def test_mac_forms_are_normalised(self, raw, expected):
        assert normalise_mac(raw) == expected

    @pytest.mark.parametrize("bad", ["", "hello", "1:2:3:4:5:6", "b827eb11223", None])
    def test_bad_macs_raise_before_reaching_a_driver(self, bad):
        with pytest.raises(ValueError):
            normalise_mac(bad)

    @pytest.mark.parametrize("bad", ["", "1.2.3", "1.2.3.999", "2001:db8::1", "1.2.3.4; rm -rf /"])
    def test_bad_ips_raise(self, bad):
        with pytest.raises(ValueError):
            normalise_ip(bad)

    def test_ip_is_canonicalised(self):
        assert normalise_ip(" 010.0.0.1 ") == "10.0.0.1"

    def test_stable_id_survives_restarts(self):
        assert stable_id("B8:27:EB:11:22:33") == stable_id("B8:27:EB:11:22:33")
        assert stable_id("B8:27:EB:11:22:33") != stable_id("B8:27:EB:11:22:34")

    def test_oui_is_lowercase_hex(self):
        assert oui("B8:27:EB:11:22:33") == "b827eb"

    def test_topic_hash_never_contains_the_serial(self):
        """T-NT-04: the public ntfy topic must not leak the device serial."""
        serial = "10000000abcdef01"
        topic = topic_hash(serial)
        assert serial not in topic
        assert len(topic) == 16
        assert topic_hash(serial, salt="other") != topic

    def test_redact_keeps_a_correlatable_prefix(self):
        redacted = redact("supersecret", keep=3)
        assert redacted.startswith("sup")
        assert len(redacted) == len("supersecret")
        assert redacted[3:] == "*" * 8
        assert redact("ab", keep=3) == "**"
        assert redact(None) == ""


# ---------------------------------------------------------------------------
# Rate-limit client key (FR-19): X-Forwarded-For must not be spoofable
# ---------------------------------------------------------------------------
class TestClientRateLimitKey:
    def test_without_trusted_proxies_the_header_is_ignored(self):
        from sentrypi.app import client_rate_limit_key

        assert client_rate_limit_key("192.168.1.20", "10.9.9.9", []) == "192.168.1.20"

    def test_untrusted_peer_cannot_spoof_its_identity(self):
        """Regression: XFF was honoured from any peer once proxies were configured."""
        from sentrypi.app import client_rate_limit_key

        trusted = ["127.0.0.1"]
        assert client_rate_limit_key("192.168.1.20", "1.2.3.4", trusted) == "192.168.1.20"

    def test_trusted_proxy_forwards_the_real_client(self):
        from sentrypi.app import client_rate_limit_key

        trusted = ["127.0.0.1"]
        assert client_rate_limit_key("127.0.0.1", "192.168.1.20", trusted) == "192.168.1.20"

    def test_chain_is_walked_from_the_right(self):
        from sentrypi.app import client_rate_limit_key

        trusted = ["127.0.0.1", "10.0.0.2"]
        # Leftmost entries are client-supplied and must not be trusted.
        xff = "6.6.6.6, 192.168.1.20, 10.0.0.2"
        assert client_rate_limit_key("127.0.0.1", xff, trusted) == "192.168.1.20"

    def test_all_hops_trusted_falls_back_to_peer(self):
        from sentrypi.app import client_rate_limit_key

        assert client_rate_limit_key("127.0.0.1", "127.0.0.1", ["127.0.0.1"]) == "127.0.0.1"
        assert client_rate_limit_key("127.0.0.1", "", ["127.0.0.1"]) == "127.0.0.1"
