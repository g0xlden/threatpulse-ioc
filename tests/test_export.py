import csv
import gzip
import json
import os

import httpx
import pytest
from stix2validator import ValidationOptions, validate_instance
from typer.testing import CliRunner

from threatpulse import cli
from threatpulse.cache import Cache
from threatpulse.http import HTTP
from threatpulse.sources import IOC_SOURCES

runner = CliRunner()
OBSERVED_AT = "2024-01-01T00:00:00.000Z"
ESCAPED_URL = "https://example.test/a'\\b,c"


@pytest.fixture
def cached_feeds(tmp_path, monkeypatch, payloads):
    monkeypatch.setenv("THREATPULSE_CACHE_DIR", str(tmp_path / "feed-cache"))
    sources = {source.key: source for source in IOC_SOURCES}
    payloads[sources["openphish"].url] += f"{ESCAPED_URL}\n".encode()
    payloads[sources["cins"].url] += b"\n171.25.193.25\n"

    def serve(request):
        return httpx.Response(200, content=payloads[str(request.url)])

    monkeypatch.setattr(cli, "HTTP", lambda: HTTP(httpx.MockTransport(serve)))
    result = runner.invoke(cli.app, ["update", "--format", "json"])
    assert result.exit_code == 0, result.output
    for source in IOC_SOURCES:
        raw, _ = Cache().paths(source)
        os.utime(raw, (1704067200, 1704067200))

    def deny_http():
        pytest.fail("Export should not instantiate the feed HTTP client")

    monkeypatch.setattr(cli, "HTTP", deny_http)
    return sources


def test_stix_export_validates_against_oasis_schema(cached_feeds, tmp_path):
    path = tmp_path / "indicators.json"
    result = runner.invoke(cli.app, ["export", "--format", "stix", "--output", str(path)])
    assert result.exit_code == 0, result.output
    bundle = json.loads(path.read_text(encoding="utf-8"))
    validation = validate_instance(bundle, ValidationOptions(version="2.1"))
    assert validation.is_valid, validation.as_dict()
    assert bundle["type"] == "bundle"
    by_pattern = {}
    for indicator in bundle["objects"]:
        source = cached_feeds[indicator["labels"][0]]
        assert indicator["type"] == "indicator"
        assert indicator["spec_version"] == "2.1"
        assert indicator["valid_from"] == OBSERVED_AT
        assert indicator["external_references"] == [{"source_name": source.name, "url": source.url}]
        by_pattern.setdefault(indicator["pattern"], set()).add(source.key)
    assert set().union(*by_pattern.values()) == cached_feeds.keys()
    assert by_pattern["[ipv4-addr:value = '171.25.193.25']"] == {"cins", "tor"}
    assert by_pattern["[ipv4-addr:value ISSUBSET '1.10.16.0/20']"] == {"spamhaus-drop-v4"}
    assert by_pattern["[ipv6-addr:value ISSUBSET '2001:678:254::/48']"] == {"spamhaus-drop-v6"}
    assert by_pattern["[domain-name:value = 'blocked.example.test']"] == {"cert-pl"}
    assert by_pattern[r"[url:value = 'https://example.test/a\'\\b,c']"] == {"openphish"}


def test_csv_export_filters_type_and_source(cached_feeds, tmp_path):
    path = tmp_path / "indicators.csv"
    result = runner.invoke(
        cli.app,
        [
            "export",
            "--format",
            "csv",
            "--output",
            str(path),
            "--source",
            "openphish",
            "--source",
            "cert-pl",
            "--source",
            "tor",
            "--type",
            "url",
            "--type",
            "domain",
        ],
    )
    assert result.exit_code == 0, result.output
    with path.open(encoding="utf-8", newline="") as data:
        reader = csv.reader(data)
        assert next(reader) == ["type", "value", "source", "observed_at"]
        assert set(map(tuple, reader)) == {
            ("url", ESCAPED_URL, "openphish", OBSERVED_AT),
            ("url", "https://login.example.test/form?session=example", "openphish", OBSERVED_AT),
            ("domain", "blocked.example.test", "cert-pl", OBSERVED_AT),
        }


def test_stix_export_can_have_no_matching_indicators(cached_feeds, tmp_path):
    path = tmp_path / "indicators.json"
    result = runner.invoke(
        cli.app,
        ["export", "--format", "stix", "--output", str(path), "--source", "tor", "--type", "url"],
    )
    assert result.exit_code == 0, result.output
    bundle = json.loads(path.read_text(encoding="utf-8"))
    assert "objects" not in bundle
    validation = validate_instance(bundle, ValidationOptions(version="2.1"))
    assert validation.is_valid, validation.as_dict()


def test_export_skips_unreadable_feeds(cached_feeds, tmp_path):
    raw, _ = Cache().paths(cached_feeds["tor"])
    raw.write_text("not an IP", encoding="utf-8")
    path = tmp_path / "indicators.csv"
    result = runner.invoke(
        cli.app,
        ["export", "--format", "csv", "--output", str(path), "--source", "tor", "--source", "cins"],
    )
    assert result.exit_code == 0, result.output
    assert "Skipping tor: Invalid cached data" in result.stderr
    with path.open(encoding="utf-8", newline="") as data:
        assert {row["source"] for row in csv.DictReader(data)} == {"cins"}


def test_export_keeps_content_and_date_from_same_snapshot(cached_feeds, tmp_path, monkeypatch):
    raw, _ = Cache().paths(cached_feeds["tor"])
    replacement = raw.with_name("replacement")
    replacement.write_text("192.0.2.42\n", encoding="utf-8")
    os.utime(replacement, (1704153600, 1704153600))
    read = Cache.read

    def refresh_after_read(cache, source):
        index = read(cache, source)
        if replacement.exists():
            replacement.replace(raw)
        return index

    monkeypatch.setattr(Cache, "read", refresh_after_read)
    path = tmp_path / "indicators.csv"
    result = runner.invoke(
        cli.app, ["export", "--format", "csv", "--output", str(path), "--source", "tor"]
    )
    assert result.exit_code == 0, result.output
    with path.open(encoding="utf-8", newline="") as data:
        assert list(csv.DictReader(data)) == [
            {
                "type": "ip",
                "value": "192.0.2.42",
                "source": "tor",
                "observed_at": "2024-01-02T00:00:00.000Z",
            }
        ]


@pytest.mark.parametrize("format_", ["stix", "csv"])
def test_export_skips_non_utf8_phishtank_url(cached_feeds, tmp_path, format_):
    raw, _ = Cache().paths(cached_feeds["phishtank"])
    entries = json.loads(gzip.decompress(raw.read_bytes()))
    entries.append({"verified": "yes", "online": "yes", "url": "https://example.test/\ud800"})
    raw.write_bytes(gzip.compress(json.dumps(entries).encode("utf-8")))

    path = tmp_path / "indicators"
    result = runner.invoke(
        cli.app, ["export", "--format", format_, "--output", str(path), "--source", "phishtank"]
    )
    assert result.exit_code == 0, result.output
    if format_ == "stix":
        bundle = json.loads(path.read_text(encoding="utf-8"))
        values = [indicator["name"] for indicator in bundle["objects"]]
    else:
        with path.open(encoding="utf-8", newline="") as data:
            values = [row["value"] for row in csv.DictReader(data)]
    assert values == ["https://support.example.test/check"]


@pytest.mark.parametrize(
    ("options", "status", "message"),
    [
        (["--source", "cisa-kev"], 2, "Unknown feed key"),
        (["--type", "cve"], 2, "Invalid value"),
        (["--source", "tor"], 1, "run threatpulse update"),
    ],
)
def test_export_errors_leave_output_untouched(tmp_path, monkeypatch, options, status, message):
    monkeypatch.setenv("THREATPULSE_CACHE_DIR", str(tmp_path / "missing-cache"))
    path = tmp_path / "indicators.csv"
    path.write_text("old export", encoding="utf-8")
    result = runner.invoke(cli.app, ["export", "--format", "csv", "--output", str(path), *options])
    assert result.exit_code == status, result.output
    assert message in result.output
    assert path.read_text(encoding="utf-8") == "old export"
