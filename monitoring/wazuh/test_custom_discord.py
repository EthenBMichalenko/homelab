"""Offline notification deduplication test; run with the Wazuh Python on Linux."""
import runpy
import tempfile
from pathlib import Path
from types import SimpleNamespace

notify = runpy.run_path(str(Path(__file__).with_name("custom-discord")))["notify"]

calls = []


def mock_post(*args, **kwargs):
    calls.append(kwargs)
    return SimpleNamespace(ok=True, status_code=204)


def event(source):
    return {
        "rule": {"id": "100211", "level": 10},
        "agent": {"name": "test"},
        "data": {"src_ip": source},
    }


with tempfile.TemporaryDirectory() as directory:
    assert notify(event("192.0.2.10"), "test", directory, mock_post)
    print("PASS: First source generates notification")

    assert not notify(event("192.0.2.10"), "test", directory, mock_post)
    print("PASS: Duplicate source is suppressed")

    assert notify(event("192.0.2.20"), "test", directory, mock_post)
    print("PASS: Different source generates notification")

    assert len(calls) == 2

print("All offline tests passed.")
