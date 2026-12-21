import json

import pytest

from hackingtool import engagement
from hackingtool.findings import FindingsFileError, load_findings


@pytest.mark.parametrize("field,value", [("severity", []), ("kind", None), ("details", "text")])
def test_reject_invalid_field_types(tmp_path, field, value):
    path = tmp_path / "findings.json"
    record = dict(kind="service", target="example.org", name="Sample", severity="info",
                  source_tool="example", details={}, raw="", timestamp="T")
    path.write_text(json.dumps([record, {**record, field: value}]), encoding="utf-8")
    with pytest.raises(FindingsFileError, match="record 2"):
        load_findings(path)


@pytest.mark.parametrize("saved", [False, True])
def test_missing_or_empty_findings(tmp_path, saved):
    path = tmp_path / "findings.json"
    if saved:
        path.write_bytes(b"[]")
    assert load_findings(path) == []


@pytest.mark.parametrize("payload", [b"{}", b'""', b"[null]", b"[{}]", b"[", b"\xff"])
def test_bad_findings_preserve_report(tmp_path, monkeypatch, capsys, payload):
    from hackingtool import cli

    monkeypatch.setattr(engagement, "ENGAGEMENTS_ROOT", tmp_path)
    e = engagement.create("example")
    e.findings_file.write_bytes(payload)
    e.report_file.write_bytes(b"previous report")
    monkeypatch.setattr("sys.argv", ["hackingtool", "--engagement", "example", "--report"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code != 0
    assert "findings.json" in capsys.readouterr().err
    assert e.report_file.read_bytes() == b"previous report"
    assert e.findings_file.read_bytes() == payload
