import gzip
import json
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import ip_network
from pathlib import Path
from typing import Generic, TypeVar

from threatpulse.check import Index, normalize, normalize_domain, normalize_ip

T = TypeVar("T")


@dataclass(frozen=True)
class Source(Generic[T]):
    key: str
    name: str
    url: str
    ttl: int
    parse: Callable[[Path], T]
    confidence: str = ""


def parse_drop(path: Path) -> Index:
    index = Index()
    with path.open(encoding="utf-8-sig") as rows:
        for row in rows:
            if row.strip():
                entry = json.loads(row)
                if "cidr" in entry:
                    index.networks.append(ip_network(entry["cidr"]))
    return index


def parse_ips(path: Path) -> Index:
    index = Index()
    with path.open(encoding="utf-8-sig") as rows:
        for row in rows:
            value = row.partition("#")[0].strip()
            if value:
                index.ips.add(normalize_ip(value))
    return index


def parse_domains(path: Path) -> Index:
    index = Index()
    with path.open(encoding="utf-8-sig") as rows:
        for row in rows:
            value = row.strip()
            if value and not value.startswith("#"):
                try:
                    index.domains.add(normalize_domain(value))
                except ValueError:
                    continue
    return index


def add_url(index: Index, value: str) -> None:
    try:
        indicator = normalize(value)
        indicator.value.encode("utf-8")
    except ValueError:
        return
    if indicator.kind == "url":
        index.urls.add(indicator.value)


def parse_openphish(path: Path) -> Index:
    index = Index()
    with path.open(encoding="utf-8-sig") as rows:
        for row in rows:
            add_url(index, row)
    return index


def parse_phishtank(path: Path) -> Index:
    index = Index()
    try:
        with gzip.open(path, "rt", encoding="utf-8-sig") as data:
            entries = json.load(data)
    except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise ValueError("Invalid PhishTank gzip data") from exc
    for entry in entries:
        if entry["verified"] == "yes" and entry["online"] == "yes":
            add_url(index, entry["url"])
    return index


def parse_kev(path: Path) -> set[str]:
    with path.open(encoding="utf-8-sig") as data:
        return {entry["cveID"] for entry in json.load(data)["vulnerabilities"]}


HOUR = 3600

KEV = Source(
    "cisa-kev",
    "CISA KEV",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    6 * HOUR,
    parse_kev,
)

IOC_SOURCES = (
    Source(
        "spamhaus-drop-v4",
        "Spamhaus DROP IPv4",
        "https://www.spamhaus.org/drop/drop_v4.json",
        HOUR,
        parse_drop,
        "high",
    ),
    Source(
        "spamhaus-drop-v6",
        "Spamhaus DROP IPv6",
        "https://www.spamhaus.org/drop/drop_v6.json",
        HOUR,
        parse_drop,
        "high",
    ),
    Source(
        "openphish",
        "OpenPhish",
        "https://openphish.com/feed.txt",
        12 * HOUR,
        parse_openphish,
        "high",
    ),
    Source(
        "phishtank",
        "PhishTank",
        "https://data.phishtank.com/data/online-valid.json.gz",
        12 * HOUR,
        parse_phishtank,
        "high",
    ),
    Source(
        "cert-pl",
        "CERT.pl",
        "https://hole.cert.pl/domains/v2/domains.txt",
        HOUR,
        parse_domains,
        "high",
    ),
    Source(
        "emerging-threats",
        "Emerging Threats",
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        6 * HOUR,
        parse_ips,
        "high",
    ),
    Source(
        "cins", "CINS", "https://cinsscore.com/list/ci-badguys.txt", 6 * HOUR, parse_ips, "context"
    ),
    Source(
        "tor",
        "Tor exit nodes",
        "https://check.torproject.org/torbulkexitlist",
        HOUR,
        parse_ips,
        "context",
    ),
)
