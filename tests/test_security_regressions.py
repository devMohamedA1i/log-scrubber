from sec_log_scrubber.core import scrub_record, scrub_string


def test_scrubs_basic_auth_and_query_params_cleanly():
    out = scrub_string("Authorization: Basic dXNlcjpwYXNz /cb?access_token=abc123&page=2")
    assert "dXNlcjpwYXNz" not in out
    assert "abc123" not in out
    assert "&page=2" in out


def test_scrubs_tuples_and_extra_sensitive_keys():
    rec = scrub_record({"client_secret": "s3cr3t", "nested": ("Bearer supersecret123",)})
    assert rec["client_secret"] == "[REDACTED]"
    assert rec["nested"] == ("Bearer [REDACTED]",)
