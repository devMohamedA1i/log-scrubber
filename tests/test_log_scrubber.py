import json

from sec_log_scrubber import scrub_json_line, scrub_string, scrub_value
from sec_log_scrubber.cli import main


def test_scrub_keys_and_bearer():
    record = {"level": "info", "authorization": "Bearer abcdefghij", "msg": "ok"}
    out = scrub_value(record)
    assert out["authorization"] == "[REDACTED]"
    assert "abcdefghij" not in json.dumps(out)


def test_cards_luhn_only():
    assert "[CARD_REDACTED]" in scrub_string("card 4111 1111 1111 1111 end")
    assert "1234 5678" in scrub_string("not card 1234 5678 9012")


def test_cookies_and_json_line():
    line = json.dumps({"cookie": "session=abc123", "note": "Bearer abcdefghij"})
    out = json.loads(scrub_json_line(line))
    assert out["cookie"] == "[REDACTED]"
    assert "abcdefghij" not in out["note"]


def test_cli(tmp_path, capsys):
    path = tmp_path / "app.log"
    path.write_text(json.dumps({"password": "hunter2", "msg": "hi"}) + "\n")
    assert main([str(path)]) == 0
    assert "hunter2" not in capsys.readouterr().out
