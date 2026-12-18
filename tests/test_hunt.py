import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import hunt  # noqa: E402

SAMPLE = Path(__file__).resolve().parent.parent / "sample_data" / "sample_cloudtrail.json"


def test_mask_hides_account_keys_and_ip():
    s = hunt.mask("arn:aws:iam::123456789012:user/a AKIAIOSFODNN7EXAMPLE 8.8.8.8")
    assert "123456789012" not in s
    assert "AKIAIOSFODNN7EXAMPLE" not in s
    assert "8.8.8.x" in s


def test_loader_reads_records_wrapper(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps({"Records": [{"eventName": "StopLogging", "eventTime": "2024-01-01T00:00:00Z"}]}))
    df, n = hunt.load_events(p)
    assert len(df) == 1 and n == 1


def test_loader_reads_json_lines(tmp_path):
    p = tmp_path / "b.jsonl"
    p.write_text('{"eventName":"A","eventTime":"2024-01-01T00:00:00Z"}\n{"eventName":"B","eventTime":"2024-01-01T00:01:00Z"}\n')
    df, _ = hunt.load_events(p)
    assert len(df) == 2


def hits_by_id():
    df, _ = hunt.load_events(SAMPLE)
    return {h["id"]: len(hits) for h, hits in hunt.run_hunts(df)}


def test_sample_hunts_find_planted_activity():
    ids = hits_by_id()
    assert ids["H1"] == 2      # StopLogging + DeleteTrail
    assert ids["H2"] == 2      # CreateUser + CreateAccessKey
    assert ids["H3"] == 1      # AttachUserPolicy
    assert ids["H4"] == 2      # GetSecretValue + GetParameter
    assert ids["H5"] > 0       # discovery burst
    assert ids["H6"] > 0       # tool user agent
    assert ids["H7"] == 1      # RunInstances
    assert ids["H8"] > 0       # access denied burst


def test_normal_users_do_not_trigger_discovery_burst():
    df, _ = hunt.load_events(SAMPLE)
    hits = dict((h["id"], x) for h, x in hunt.run_hunts(df))["H5"]
    assert not hits["identity"].str.contains("alice|bob").any()
