"""The SIEM connections in the integration catalogue: fields, set-up steps and the least rights that are enough."""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..util.forms import FieldSpec as F
from ..util.forms import KindSpec

_VERIFY = F("verify_tls", "Verify TLS certificate", "bool", default=True, help="Turn off only for a lab system with a "
                                                                               "self-signed certificate.")
_ALERTS = F("alert_index", "Index with ALA's alerts", default="ala-alerts", max_length=80,
            help="The name ALA writes to, without organisation and month.")


def _sources(example: str, what: str) -> F:
    return F("sources", "Where your logs are (optional)", max_length=8000, multiline=True,
             help=f"Only when a log is not in its usual place. One per line: product/service = {what}, for example {example}")


SIEM_KINDS = (
    KindSpec("siem.splunk", "siem", "Splunk", "Creates dashboards, alerts on ALA's findings and scheduled searches from "
             "ALA's detection rules in a Splunk app.",
             (F("url", "Management URL", "url", True, help="For example https://splunk.example:8089"),
              F("token", "Bearer token", "secret", True),
              F("app", "Splunk app", default="search", max_length=80, help="The app that dashboards and alerts are put in."),
              F("alert_index", "Index with ALA's alerts", default="ala", max_length=80),
              F("log_index", "Index with your logs", default="*", max_length=80, help="Searched by the detection rules. Naming "
                "it makes them faster."),
              _sources('aws/cloudtrail = index=cloud sourcetype="aws:cloudtrail"', "search terms"), _VERIFY),
             ("In Splunk, create a role with the capabilities below and write permission on the app you chose.",
              "Create a user with that role, then a token for it: Settings > Tokens.",
              "Scheduled searches run with the rights of this user, so it must be able to read the log indexes."),
             "capabilities: search, schedule_search, rest_properties_get, edit_tokens_own\n"
             "indexes it may search: ala and your log indexes\nwrite permission: only the chosen app"),
    KindSpec("siem.elastic", "siem", "Elastic (Kibana)", "Creates dashboards in Kibana, and detection rules in Elastic Security "
             "for ALA's findings and from ALA's own rules.",
             (F("url", "Kibana URL", "url", True, help="For example https://kibana.example:5601"),
              F("space", "Kibana space", max_length=60, help="Leave empty for the default space."),
              F("api_key", "API key", "secret", help="The encoded form. Or use a user name and password."),
              F("username", "User name", max_length=200), F("password", "Password", "secret"),
              F("indexer_url", "Elasticsearch URL (optional)", "url", help="With it, ALA also installs the field types that the "
                "dashboards need."), _ALERTS,
              _sources("aws/cloudtrail = logs-aws.cloudtrail-*", "index pattern"), _VERIFY),
             ("In Kibana, create a role with the rights below, and a user with that role.",
              "Sign in as that user and create an API key: Stack Management > API keys.",
              "Detection rules run with the rights of this key. They stop when it is deleted or expires."),
             "Kibana: Saved Objects Management (all), Security (all)\n"
             "Elasticsearch indices: read, view_index_metadata on ala-alerts-* and your log indices\n"
             "Elasticsearch cluster (only with an Elasticsearch URL): manage_index_templates"),
    KindSpec("siem.opensearch", "siem", "OpenSearch", "Creates dashboards in OpenSearch Dashboards, and alerting monitors for "
             "ALA's findings and from ALA's own rules.",
             (F("url", "OpenSearch Dashboards URL", "url", True, help="For example https://dashboards.example:5601"),
              F("indexer_url", "OpenSearch URL", "url", True, help="For example https://opensearch.example:9200"),
              F("username", "User name", required=True, max_length=200), F("password", "Password", "secret", True),
              F("dashboards_tenant", "Dashboards tenant", max_length=60, help="For example global. Leave empty for the user's own."),
              _ALERTS, _sources("aws/cloudtrail = my-cloudtrail-*", "index pattern"), _VERIFY),
             ("Create an internal user for ALA and map it to the roles below.",
              "Monitors run with the rights of this user, so it must be able to read the log indexes."),
             "roles: kibana_user, alerting_full_access\nindex permissions: read on ala-alerts-* and your log indexes\n"
             "cluster permission: cluster:admin/indices/template/put (index_template)"),
    KindSpec("siem.wazuh", "siem", "Wazuh", "Creates dashboards in the Wazuh dashboard, monitors in its indexer and, with Wazuh 4, "
             "rules in the manager.",
             (F("url", "Wazuh dashboard URL", "url", True, help="For example https://wazuh.example"),
              F("indexer_url", "Wazuh indexer URL", "url", True, help="For example https://wazuh-indexer.example:9200"),
              F("username", "Indexer user name", required=True, max_length=200),
              F("password", "Indexer password", "secret", True),
              F("manager_url", "Manager API URL (optional)", "url", help="For example https://wazuh-manager.example:55000. Needed "
                "to install rules."),
              F("manager_username", "Manager API user", max_length=200), F("manager_password", "Manager API password", "secret"),
              F("alert_sender", "ALA's address as the manager sees it", max_length=45, help="Recommended with a manager: the "
                "rules for ALA's alerts then ignore lines from any other machine that pretend to be ALA."),
              F("first_rule_id", "First rule number", "int", default=111000, help="ALA numbers its rules from here to 120000 and "
                "skips numbers already in use."),
              F("dashboards_tenant", "Dashboards tenant", max_length=60, help="For example global."),
              _ALERTS, _sources("aws/cloudtrail = 80200", "number of the rule to build on"), _VERIFY),
             ("Create a user in the indexer for ALA and map it to the roles below.",
              "For rules, create a Wazuh API user with the policy below: Wazuh menu > Server management > Security.",
              "New rules work after a restart of the manager. ALA restarts it only when you tick that box."),
             "indexer roles: kibana_user, alerting_full_access; read on ala-alerts-* and wazuh-alerts-*\n"
             "manager API: rules:read, rules:update, rules:delete, decoders:read, decoders:update, decoders:delete,\n"
             "  manager:read, manager:restart (only to let ALA restart it)"),
)

_PRODUCT = r"[a-z0-9]+(?:/[a-z0-9_.-]+)?"


def check_config(kind: str, cfg: dict[str, Any], secrets: set[str]) -> None:
    """Whatever ends up inside a query is plain; raises ValueError with a message for the form."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", str(cfg.get("alert_index") or "ala")):
        raise ValueError("Index with ALA's alerts: use letters, digits, - and _ only")
    if not re.fullmatch(r"[A-Za-z0-9_*-]{1,80}", str(cfg.get("log_index") or "*")):
        raise ValueError("Index with your logs: use letters, digits, *, - and _ only")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", str(cfg.get("app") or "search")):
        raise ValueError("Splunk app: use the app's folder name (letters, digits, - and _)")
    if cfg.get("space") and not re.fullmatch(r"[a-z0-9_-]{1,60}", str(cfg["space"])):
        raise ValueError("Kibana space: use the space's identifier (small letters, digits, - and _)")
    if cfg.get("dashboards_tenant") and not re.fullmatch(r"[A-Za-z0-9_-]{1,60}", str(cfg["dashboards_tenant"])):
        raise ValueError("Dashboards tenant: use letters, digits, - and _ only")
    if kind == "siem.elastic" and "api_key" not in secrets and not (cfg.get("username") and "password" in secrets):
        raise ValueError("enter an API key, or a user name and password")
    if cfg.get("alert_sender"):
        try:
            ipaddress.ip_address(str(cfg["alert_sender"]))
        except ValueError:
            raise ValueError("ALA's address: enter one IP address, for example 10.0.5.20") from None
    if kind == "siem.wazuh":
        if not 100_000 <= int(cfg.get("first_rule_id") or 111_000) <= 119_000:
            raise ValueError("First rule number: between 100000 and 119000, Wazuh's range for local rules")
        if cfg.get("manager_url") and not (cfg.get("manager_username") and "manager_password" in secrets):
            raise ValueError("enter the user name and password of the manager API together with its address")
    for n, line in enumerate(str(cfg.get("sources") or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, eq, v = (x.strip() for x in line.partition("="))
        ok = eq and v and re.fullmatch(_PRODUCT, k.lower())
        if kind == "siem.splunk":
            ok = ok and not re.search(r"[|\[\]`$\\]", v) and v.count('"') % 2 == 0 and v.count("(") == v.count(")")
        elif kind == "siem.wazuh":
            ok = ok and re.fullmatch(r"\d{1,6}(?:\s*,\s*\d{1,6})*", v)
        else:
            ok = ok and re.fullmatch(r"[a-z0-9_.*-]+(?:,[a-z0-9_.*-]+)*", v)
        if not ok:
            raise ValueError(f"Where your logs are, line {n}: write it as in the example below the field")
