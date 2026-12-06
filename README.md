# ThreatPulse-IOC

ThreatPulse is a local-first CLI for defensive threat intelligence. It ranks recent NVD CVEs,
marks CISA Known Exploited Vulnerabilities (KEV), and looks up IPs, domains and URLs in public
feeds. No API keys, database or paid hosting are required.

## Install and use

Requires Python 3.11+. On PowerShell, activate the environment with `.venv\Scripts\Activate.ps1`.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install .

threatpulse cves --days 7 --keyword linux --format md --output cves.md
threatpulse update
threatpulse check 1.10.16.1 --format json
threatpulse check example.org --format md --output indicator.md
```

`cves`, `update`, and `check` accept `--format md|json` and `--output FILE`. Without either option they
display a Rich terminal report. When only an output path is given, a `.json` suffix selects
JSON; otherwise the file is Markdown. `cves` searches a 1–120-day publication window and
sorts by the best available CVSS score, preferring v4, v3.1, v3.0, then v2 for each CVE.
If KEV is unavailable, membership is unknown (`null` in JSON); NVD results still appear,
but the command exits with status 1. A partial `update` reports every source and exits 1.

## Export indicators

Run `threatpulse update` to populate the cache, then export to a file:

```sh
threatpulse export --format stix --output indicators.json
threatpulse export --format csv --output phishing.csv --type url --source openphish --source phishtank
```

Both options `--type` (`ip`, `domain`, or `url`) and `--source` can be repeated.
Values within an option are alternatives; the type and source filters both have to match.
Omit either filter to include all its values. Source keys: `spamhaus-drop-v4`,
`spamhaus-drop-v6`, `openphish`, `phishtank`, `cert-pl`, `emerging-threats`, `cins`, `tor`.
The `ip` type includes IPv4, IPv6, and CIDRs without expanding networks into addresses.

Export reads only the IOC cache (including stale snapshots) and never fetches feeds or opens
indicator URLs. It warns about missing or unreadable selected feeds and exits with status 1
without writing a file if none are readable. If the selected feeds are readable but the
filters match nothing, CSV contains only a header and the STIX bundle has no objects.

- **STIX 2.1** groups `indicator` objects in a JSON bundle. OpenCTI and MISP can
  import STIX bundles with their STIX importers; Microsoft Sentinel's file importer
  expects the bundle's `objects` array, not its wrapper.
- **CSV** is a UTF-8 lookup file for Splunk or Elastic with fields
  `type,value,source,observed_at`. Use `value` as the lookup key; exact matches do not
  cover CIDR members or subdomains. Import it as data, not as a spreadsheet.

Both formats keep one record per indicator and source. The UTC snapshot date
(`observed_at` in CSV, `valid_from` in STIX) is when the cached feed file was written,
not when the publisher first saw the indicator. STIX also carries the source key as a
label and the publisher name and feed URL as an external reference. Review the
[publisher terms](#sources) before sharing exports. See the
[Spanish walkthrough](APRENDIZAJE_Y_ARQUITECTURA.md#4-exportar-y-cargar-indicadores) for import steps.

## Docker

```sh
docker build -t threatpulse-ioc .
docker run --rm -v threatpulse-cache:/home/threatpulse/.cache/threatpulse threatpulse-ioc update
docker run --rm -v threatpulse-cache:/home/threatpulse/.cache/threatpulse threatpulse-ioc check 1.10.16.1
docker run --rm -v threatpulse-cache:/home/threatpulse/.cache/threatpulse threatpulse-ioc cves --days 7 --format json > cves.json
```

The container runs as UID 10001, not root. Reuse the named volume to persist the cache.
Save reports by redirecting standard output as above or by mounting a directory writable
by that UID and passing `--output`.

## Architecture and verdicts

```mermaid
flowchart LR
    Update["update"] --> Sources["Feed connectors"]
    Sources <-->|"Snapshots and validators"| Cache["Local TTL cache"]
    Check["check"] -->|"Read only"| Cache
    CVEs["cves"] -->|"CISA KEV"| Cache
    CVEs -->|"Paced requests"| NVD["NVD CVE API"]
    Update --> Reports["Rich / Markdown / JSON"]
    Check --> Reports
    CVEs --> Reports
```

- **Malicious:** at least one match from DROP, OpenPhish, PhishTank, CERT.pl or Emerging Threats.
- **Suspicious:** only CINS or Tor matches. Being a Tor exit is not evidence of malicious activity.
- **No data:** no matches in available snapshots. This does not mean the indicator is safe.

IPs match exact records and CIDRs; domains match exact records or listed parents; URLs match
an exact normalized URL or their host. `check` is offline: it never visits a URL or resolves
a domain. Results report matching sources and cache coverage, including stale or missing data.
The cache defaults to `~/.cache/threatpulse/`; set `THREATPULSE_CACHE_DIR` to override it.
Expired snapshots are conditionally revalidated when possible. A failed refresh keeps the
previous usable copy.

## Sources

All requests use a project-specific User-Agent. The unauthenticated NVD limit is five
requests per 30 seconds, so requests within one command are spaced just over six seconds
apart. Avoid running concurrent NVD commands from one IP. Feed pulls use publisher endpoints
with TTLs instead of scraping.

| Source | Data | TTL | Publisher terms and reuse |
| --- | --- | --- | --- |
| [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVEs and CVSS | Live | [NVD API terms](https://nvd.nist.gov/developers/terms-of-use). This product uses data from the NVD API but is not endorsed or certified by the NVD. |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploitation | 6h | Use the published catalog and preserve source attribution. |
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | IPv4 and IPv6 CIDRs | 1h | Follow Spamhaus DROP terms and attribution instructions; retain the feed's notices. |
| [OpenPhish Community](https://openphish.com/phishing_feeds.html) | Phishing URLs | 12h | Community tier; follow [OpenPhish terms](https://openphish.com/terms.html), including redistribution restrictions. |
| [PhishTank](https://phishtank.org/developer_info.php) | Verified online phishing URLs, gzip JSON | 12h | Use the published no-key bulk endpoint, subject to PhishTank's developer limits and terms. |
| [CERT.pl](https://cert.pl/en/warning-list/) | Harmful domains | 1h | Follow CERT.pl's blocklist use and reuse instructions. |
| [Emerging Threats Open](https://rules.emergingthreats.net/blockrules/) | Compromised IPs | 6h | Use the public Open list; confirm upstream license notices before redistribution. |
| [CINS](https://cinsscore.com/) | Contextual IP reputation | 6h | Public list; check the publisher's terms before reuse beyond local lookups. |
| [Tor Project](https://check.torproject.org/torbulkexitlist) | Tor exit IPs | 1h | Use as context only; review Tor Project terms before reusing the exit list. |

URLhaus, ThreatFox and Feodo Tracker are not used: their feeds require authentication
or did not meet the unauthenticated freshness requirement. The MIT license applies to
the project's code, not upstream feeds. Do not commit or redistribute cached feeds.

## Development

```sh
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

Tests use small offline fixtures and mocked requests, and validate STIX against the bundled
OASIS STIX 2.1 schemas and pattern rules. See the
[maintainer guide](MAINTAINER_GUIDE.md) and
[architecture walkthrough](APRENDIZAJE_Y_ARQUITECTURA.md) in Spanish.
