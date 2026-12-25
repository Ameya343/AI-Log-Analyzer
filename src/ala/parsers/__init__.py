"""Parser registry: one parser per source type, all producing ECS (FR-NRM-1/2, NFR-6).

Adding a log source means adding a Parser subclass with ``names`` and registering it; no
core code changes are needed.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from ..cloud.actions import tag_cloud_action
from ..schema.event import Event, finalize, get
from .auditd import AuditdParser
from .base import ParseError, Parser, RawRecord, SkipRecord
from .cloud import AzureParser, CloudTrailParser, GCPAuditParser, GuardDutyParser, K8sAuditParser, VPCFlowParser
from .cloud_auto import CloudAutoParser
from .cloud_services import (AlibabaParser, AzureFlowParser, AzureResourceParser, CloudFrontParser, DefenderParser,
                             ELBParser, GCPLogParser, IBMParser, OCIParser, ResolverParser, S3AccessParser, SCCParser,
                             SecurityHubParser, WAFParser)
from .devices import FortiGateParser
from .dns import DNSParser
from .linux import SyslogParser
from .network import FirewallParser, SnortParser, SuricataParser, ZeekParser
from .platform import ECSParser, GenericParser, SplunkParser, WazuhParser
from .saas import CodeHostParser, M365Parser, OktaParser, WorkspaceParser
from .web import WebAccessParser
from .windows import WindowsParser

log = logging.getLogger("ala.parsers")

_REGISTRY: dict[str, type[Parser]] = {}


def register(cls: type[Parser]) -> type[Parser]:
    for name in cls.names:
        _REGISTRY[name.lower()] = cls
    return cls


for _cls in (WindowsParser, SyslogParser, AuditdParser, DNSParser, FirewallParser, ZeekParser, SuricataParser,
             SnortParser, CloudTrailParser, VPCFlowParser, GuardDutyParser, AzureParser, GCPAuditParser,
             K8sAuditParser, S3AccessParser, ELBParser, CloudFrontParser, WAFParser, ResolverParser, SecurityHubParser,
             AzureFlowParser, AzureResourceParser, DefenderParser, GCPLogParser, SCCParser, OCIParser, AlibabaParser,
             IBMParser, M365Parser, WorkspaceParser, OktaParser, CodeHostParser, WebAccessParser, FortiGateParser,
             CloudAutoParser, ECSParser,
             WazuhParser, SplunkParser, GenericParser):
    register(_cls)


def create_parser(source_type: str) -> Parser:
    cls = _REGISTRY.get((source_type or "").lower())
    if cls is None:
        raise KeyError(f"no parser for source type {source_type!r}")
    return cls()


def native_fields(source_type: str, original: str) -> dict[str, Any] | None:
    """The fields of a stored original line, read again by its parser. A stored event leaves them out, because the line
    is only stored encrypted. None if the parser keeps none, or if the line alone does not say what its columns are."""
    lines = original.split("\n") if "msg=audit(" in original else [original]      # one audit event is several lines
    try:
        parser = create_parser(source_type)
        found = [ev for ln in lines for ev in parser.parse(RawRecord("", "", source_type, ln))] + parser.flush()
    except Exception:  # noqa: BLE001 - whatever is wrong with the line, the event itself can still be used
        return None
    return next((n for n in (get(ev, "ala.native") for ev in found) if n), None)


def known_source_types() -> list[str]:
    return sorted(_REGISTRY)


@dataclass
class NormalizeResult:
    events: list[Event] = field(default_factory=list)
    failures: list[tuple[RawRecord, str]] = field(default_factory=list)
    skipped: int = 0


class Normalizer:
    """Keeps one parser instance per (tenant, source) so stateful parsers stay consistent."""

    def __init__(self, is_own_alert: Any = None) -> None:
        self._is_own_alert = is_own_alert
        self._parsers: dict[tuple[str, str, str], Parser] = {}

    def _parser(self, rec: RawRecord) -> Parser:
        key = (rec.tenant, rec.source_id, rec.source_type.lower())
        p = self._parsers.get(key)
        if p is None:
            p = create_parser(rec.source_type)
            if isinstance(p, (ECSParser, WazuhParser)):
                p.is_own_alert = self._is_own_alert
            self._parsers[key] = p
        return p

    def normalize(self, records: list[RawRecord]) -> NormalizeResult:
        res = NormalizeResult()
        for rec in records:
            try:
                events = self._parser(rec).parse(rec)
            except SkipRecord:
                res.skipped += 1
                continue
            except (ParseError, KeyError, UnicodeError) as exc:
                res.failures.append((rec, str(exc)[:300]))
                continue
            except Exception as exc:  # noqa: BLE001 - a parser bug must not stop the pipeline
                log.exception("parser %s crashed", rec.source_type)
                res.failures.append((rec, f"parser error: {type(exc).__name__}: {str(exc)[:200]}"))
                continue
            for ev in events:
                self._seal(ev, rec)
                res.events.append(ev)
        return res

    def flush(self) -> list[Event]:
        out: list[Event] = []
        for (tenant, source_id, _), parser in self._parsers.items():
            for ev in parser.flush():
                ev.setdefault("ala", {})["tenant"] = tenant
                finalize(ev)
                out.append(ev)
        return out

    @staticmethod
    def _seal(ev: Event, rec: RawRecord) -> None:
        ala = ev.setdefault("ala", {})
        ala["tenant"] = rec.tenant  # the connector's tenant always wins over anything in the payload
        ala.setdefault("source", {"id": rec.source_id, "type": rec.source_type})
        if rec.meta.get("doc") in ("original", "copy"):     # set by the connector: see NormalizeStage._seen_before
            ala["doc"] = rec.meta["doc"]
        if rec.meta.get("label"):  # simulator / labelled datasets only; connectors never set this
            ala["label"] = rec.meta["label"]
        tag_cloud_action(ev)
        finalize(ev)


__all__ = ["Parser", "RawRecord", "ParseError", "SkipRecord", "create_parser", "known_source_types",
           "Normalizer", "NormalizeResult", "native_fields", "register"]
