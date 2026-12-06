import csv
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from os.path import samestat
from pathlib import Path
from typing import TextIO
from uuid import uuid4

from threatpulse.cache import Cache, temporary_file
from threatpulse.check import Index
from threatpulse.http import FetchError
from threatpulse.sources import Source


class ExportFormat(StrEnum):
    STIX = "stix"
    CSV = "csv"


class IOCType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"


@dataclass(frozen=True)
class Record:
    kind: IOCType
    value: str
    source: Source[Index]
    observed_at: str
    object_type: str
    operator: str = "="

    def stix(self, created_at: str) -> dict:
        literal = self.value.replace("\\", "\\\\").replace("'", "\\'")
        return {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid4()}",
            "created": created_at,
            "modified": created_at,
            "valid_from": self.observed_at,
            "name": self.value,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "pattern": f"[{self.object_type}:value {self.operator} '{literal}']",
            "labels": [self.source.key, self.source.confidence],
            "external_references": [{"source_name": self.source.name, "url": self.source.url}],
        }


def stix_timestamp(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def read_source(cache: Cache, source: Source[Index], kinds: set[IOCType]) -> Iterator[Record]:
    raw, _ = cache.paths(source)
    try:
        for _ in range(2):
            before = raw.stat()
            index = cache.read(source)
            after = raw.stat()
            if samestat(before, after) and before.st_mtime_ns == after.st_mtime_ns:
                break
        else:
            raise FetchError("Cached data changed during export; retry after threatpulse update")
    except OSError as exc:
        raise FetchError("No readable cached data; run threatpulse update") from exc
    observed_at = stix_timestamp(datetime.fromtimestamp(after.st_mtime, UTC))

    def records() -> Iterator[Record]:
        if IOCType.IP in kinds:
            for ip in sorted(index.ips, key=lambda ip: (ip.version, int(ip))):
                yield Record(IOCType.IP, str(ip), source, observed_at, f"ipv{ip.version}-addr")
            for network in sorted(set(index.networks), key=str):
                yield Record(
                    IOCType.IP,
                    str(network),
                    source,
                    observed_at,
                    f"ipv{network.version}-addr",
                    "ISSUBSET",
                )
        if IOCType.DOMAIN in kinds:
            for domain in sorted(index.domains):
                yield Record(IOCType.DOMAIN, domain, source, observed_at, "domain-name")
        if IOCType.URL in kinds:
            for url in sorted(index.urls):
                yield Record(IOCType.URL, url, source, observed_at, "url")

    return records()


def write_stix(output: TextIO, records: Iterator[Record]) -> None:
    created_at = stix_timestamp(datetime.now(UTC))
    output.write(f'{{"type":"bundle","id":"bundle--{uuid4()}"')
    first = next(records, None)
    if first is not None:
        output.write(',"objects":[\n')
        json.dump(first.stix(created_at), output, ensure_ascii=False)
        for record in records:
            output.write(",\n")
            json.dump(record.stix(created_at), output, ensure_ascii=False)
        output.write("\n]")
    output.write("}\n")


def write_export(path: Path, format_: ExportFormat, records: Iterator[Record]) -> None:
    with temporary_file(path.parent) as temporary:
        with temporary.open("w", encoding="utf-8", newline="") as output:
            if format_ == ExportFormat.STIX:
                write_stix(output, records)
            else:
                writer = csv.writer(output)
                writer.writerow(("type", "value", "source", "observed_at"))
                writer.writerows(
                    (record.kind, record.value, record.source.key, record.observed_at)
                    for record in records
                )
        temporary.replace(path)
