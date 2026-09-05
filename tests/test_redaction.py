"""
Unit tests for privacy-safe redaction engine.
"""

from traceir.collectors.redact import PrivacyRedactor


def test_ip_redaction():
    redactor = PrivacyRedactor()
    text = "Attacker connected from 198.18.0.55 to internal target 10.0.1.200."
    sanitized = redactor.redact_text(text)
    # The real IPs should be replaced by safe documentation IP
    assert "198.18.0.55" not in sanitized
    assert "10.0.1.200" not in sanitized
    assert "198.51.100." in sanitized


def test_loopback_and_preserve_tokens():
    redactor = PrivacyRedactor()
    text = "Connecting to 127.0.0.1 on localhost."
    sanitized = redactor.redact_text(text)
    # 127.0.0.1 and localhost should be preserved
    assert "127.0.0.1" in sanitized
    assert "localhost" in sanitized


def test_username_and_domain_redaction():
    redactor = PrivacyRedactor()
    text = "Account CORP_PROD\\secadmin initiated execution."
    sanitized = redactor.redact_text(text)
    assert "secadmin" not in sanitized
    assert "[REDACTED_DOMAIN\\[REDACTED_USER]]" in sanitized


def test_recursive_structure_redaction():
    redactor = PrivacyRedactor()
    payload = {
        "event_id": "test-1",
        "ip": "203.0.114.99",
        "users": ["CONTOSO\\alice", "CONTOSO\\bob"],
        "metadata": {
            "source": "172.16.5.10",
            "safe_host": "SYNTH_HOST_01",
        },
    }
    redacted = redactor.redact(payload)
    assert redacted["event_id"] == "test-1"
    assert "203.0.114.99" not in redacted["ip"]
    assert "alice" not in redacted["users"][0]
    assert "bob" not in redacted["users"][1]
    assert "172.16.5.10" not in redacted["metadata"]["source"]
    # Preserved token remains intact
    assert redacted["metadata"]["safe_host"] == "SYNTH_HOST_01"


def test_windows_user_path_structure_and_host_metadata_are_preserved_safely():
    redactor = PrivacyRedactor()
    redacted = redactor.redact({
        "path": r"C:\Users\alice\Documents\report.txt",
        "client_name": "CORP-LAPTOP-42",
        "token": "secret-value",
    })
    assert redacted["path"] == r"C:\Users\[USER]\Documents\report.txt"
    assert redacted["client_name"].startswith("[HOST_")
    assert redacted["token"] == "[REDACTED_SECRET]"
