"""Readable feature names and sentence templates (SRS section 9, "Readable feature names").

Every model feature has a display name and two phrases: one for a high value (or yes), one for a low value (or no).
The value decides which one is used, not whether it raised the score: a low value can raise a score too, and an
explanation must be true. The second phrase often says "not known", because there may be too little history or the log
may not say.

Phrases may use the detection context (``{src_ip}``, ``{user}``, ``{country}``, ``{domain}``...) and the value ``{v}``.
``{s}``, ``{es}``, ``{y}``, ``{were}`` and ``{different}`` follow the value: 1 failed login, 2 failed logins.
"""
from __future__ import annotations

from typing import Any

# name: (display name, phrase for a high value or yes, phrase for a low value or no, kind)
FEATURES: dict[str, tuple[str, str, str, str]] = {
    # auth_src
    "failed_logins_src_5m": ("failed logins from this IP in 5 minutes",
                             "{v:.0f} failed login{s} came from {src_ip} in 5 minutes",
                             "only {v:.0f} failed login{s} came from this IP", "count"),
    "distinct_users_per_src_5m": ("accounts tried from this IP in 5 minutes",
                                  "{src_ip} tried {v:.0f} {different}account{s} in 5 minutes",
                                  "only {v:.0f} account{s} {were} tried from this IP", "count"),
    "distinct_hosts_per_src_5m": ("hosts targeted from this IP in 5 minutes", "{src_ip} targeted {v:.0f} host{s}",
                                  "only {v:.0f} host{s} {were} targeted", "count"),
    "auth_rate_src_1m": ("logon attempts per minute from this IP", "there {were} {v:.0f} logon attempt{s} in one minute",
                         "there {were} only {v:.0f} logon attempt{s} in one minute", "count"),
    "failure_ratio_src_1h": ("share of failed logons from this IP (1 h)", "{pct} of logons from this IP failed",
                             "only {pct} of logons from this IP failed", "ratio"),
    "success_after_failures": ("success right after failures", "a login succeeded right after the failures",
                               "no login succeeded right after failures", "flag"),
    "src_is_external": ("source is on the internet", "the source address is on the internet",
                        "the source address is not on the internet", "flag"),
    "source_is_known_vpn_range": ("source is a known VPN range", "the IP is outside known VPN ranges",
                                  "the IP is in a known VPN range", "flag"),
    "src_threat_intel": ("source in threat intelligence", "the source IP is on a threat-intelligence list",
                         "the source IP is not on threat lists", "flag"),
    "new_source_ip": ("first time this IP was seen", "this IP was never seen before", "this IP has been seen before",
                      "flag"),
    "off_hours": ("outside business hours", "it happened outside business hours", "it happened in business hours",
                  "flag"),
    # auth_user
    "failed_logins_user_10m": ("failed logins for this user in 10 minutes", "there {were} {v:.0f} failed login{s} for {user}",
                               "there {were} only {v:.0f} failed login{s} for this user", "count"),
    "distinct_src_ips_user_1h": ("source IPs for this user in 1 hour",
                                 "{user} logged on from {v:.0f} address{es} in an hour",
                                 "the user logged on from only {v:.0f} address{es} in an hour", "count"),
    "distinct_hosts_user_1h": ("hosts logged on to in 1 hour", "{user} logged on to {v:.0f} host{s} in an hour",
                               "the user logged on to only {v:.0f} host{s} in an hour", "count"),
    "source_country_new_for_user": ("source country new for the user",
                                    "the source country ({country}) is new for {user}",
                                    "no new source country was seen for this user", "flag"),
    "host_new_for_user": ("first-time host for the user", "{user} never logged on to {host} before",
                          "no new host was seen for this user", "flag"),
    "src_ip_new_for_user": ("source IP new for the user", "{user} never logged on from {src_ip} before",
                            "no new source IP was seen for this user", "flag"),
    "impossible_travel_kmh": ("travel speed between logons (km/h)", "the logons imply travel at {v:,.0f} km/h",
                              "nothing points to impossible travel", "number"),
    "off_hours_for_user": ("unusual hour for the user", "{user} rarely logs on at this hour",
                           "the hour is not known to be unusual for this user", "flag"),
    "logon_type_new_for_user": ("logon type new for the user", "the logon type ({logon_type}) is new for {user}",
                                "no new logon type was seen for this user", "flag"),
    "privileged_user": ("privileged account", "the account is privileged", "the account is not known to be privileged",
                        "flag"),
    "remote_interactive": ("remote interactive logon", "it was a remote interactive logon",
                           "the log does not show a remote interactive logon", "flag"),
    "mfa_not_used": ("no MFA", "no multi-factor authentication was used", "the log does not show a logon without MFA",
                     "flag"),
    # process
    "parent_child_rarity": ("rarity of this parent/child process pair", "{parent} rarely starts {child} on these hosts",
                            "{parent} starting {child} is not known to be rare here", "ratio"),
    "process_new_for_group": ("first-time program for this host group", "{child} never ran on these hosts before",
                              "the program is not known to be new here", "flag"),
    "office_parent": ("started by an Office application", "an Office application ({parent}) started it",
                      "the log does not show an Office application starting it", "flag"),
    "shell_child": ("is a shell or script host", "{child} is a shell or script host", "it is not a shell", "flag"),
    "encoded_command": ("encoded command line", "the command line is base64-encoded",
                        "the command line shows no encoded part", "flag"),
    "cmdline_entropy": ("command-line randomness (entropy)", "the command line looks random (entropy {v:.1f})",
                        "the command line does not look random", "number"),
    "cmdline_length": ("command-line length (log10)", "the command line is unusually long",
                       "the command line is not unusually long", "number"),
    "lolbin": ("living-off-the-land binary", "{child} is a system binary often abused by attackers",
               "it is not a system binary known to be abused", "flag"),
    "download_indicator": ("downloads from the network", "the command line downloads content from the network",
                           "the command line shows no download", "flag"),
    "tree_depth": ("process-tree depth", "the process sits {v:.0f} level{s} deep in its tree",
                   "the process sits only {v:.0f} level{s} deep in its tree", "count"),
    "suspicious_chain": ("Office → shell chain in the process tree", "the process tree is {chain}",
                         "no Office application started a shell in the process tree", "flag"),
    "user_privileged": ("run by a privileged account", "it ran as a privileged account",
                        "the account is not known to be privileged", "flag"),
    # dns_domain
    "query_length": ("query name length", "the queried name is {v:.0f} character{s} long",
                     "the queried name is only {v:.0f} character{s} long", "count"),
    "subdomain_entropy": ("subdomain randomness (entropy)", "the subdomain looks random (entropy {v:.1f})",
                          "the subdomain does not look random", "number"),
    "label_count": ("number of labels in the name", "the name has {v:.0f} label{s}",
                    "the name has only {v:.0f} label{s}", "count"),
    "longest_label": ("longest label length", "one label is {v:.0f} character{s} long",
                      "the longest label has only {v:.0f} character{s}", "count"),
    "digit_ratio_subdomain": ("digits in the subdomain", "the subdomain is {pct} digits",
                              "only {pct} of the subdomain is digits", "ratio"),
    "distinct_subdomains_per_domain_10m": ("distinct subdomains of {domain} in 10 minutes",
                                           "{v:.0f} {different}subdomain{s} of {domain} {were} queried in 10 minutes",
                                           "only {v:.0f} subdomain{s} of this domain {were} queried", "count"),
    "queries_per_domain_10m": ("queries to the domain in 10 minutes", "{domain} was queried {v:.0f} time{s}",
                               "the domain was queried only {v:.0f} time{s}", "count"),
    "txt_null_any_ratio_10m": ("share of TXT/NULL/ANY queries", "{pct} of the queries were TXT/NULL/ANY",
                               "only {pct} of the queries were TXT/NULL/ANY", "ratio"),
    "subdomain_bytes_10m": ("bytes encoded in subdomains (log10)", "a lot of data was packed into subdomains",
                            "little data was packed into subdomains", "number"),
    "nxdomain_ratio_domain_10m": ("share of NXDOMAIN answers for the domain", "{pct} of answers were NXDOMAIN",
                                  "only {pct} of answers were NXDOMAIN", "ratio"),
    "answer_mismatch": ("answer differs from the baseline",
                        "the answer for {qname} differs from every answer seen before",
                        "the answer does not differ from a known baseline", "flag"),
    "ttl_anomaly": ("unusually low TTL", "the answer TTL is far below the usual value", "the TTL is not unusually low",
                    "flag"),
    "domain_threat_intel": ("domain in threat intelligence", "the domain is on a threat-intelligence list",
                            "the domain is not on threat lists", "flag"),
    "domain_new": ("first time the domain was seen", "{domain} was never queried before",
                   "the domain is not known to be new", "flag"),
    # dns_host
    "nxdomain_count_host_5m": ("NXDOMAIN answers for the host in 5 minutes", "{client} got {v:.0f} NXDOMAIN answer{s}",
                               "only {v:.0f} NXDOMAIN answer{s} came back", "count"),
    "nxdomain_ratio_host_5m": ("share of failed lookups for the host", "{pct} of the host's lookups failed",
                               "only {pct} of the host's lookups failed", "ratio"),
    "distinct_domains_host_5m": ("distinct domains looked up in 5 minutes", "{client} looked up {v:.0f} domain{s}",
                                 "only {v:.0f} domain{s} {were} looked up", "count"),
    "distinct_nx_domains_host_5m": ("distinct non-existent domains in 5 minutes",
                                    "{client} looked up {v:.0f} non-existent domain{s}",
                                    "only {v:.0f} non-existent domain{s} {were} looked up", "count"),
    "queries_host_1m": ("DNS queries per minute", "there {were} {v:.0f} DNS quer{y} in one minute",
                        "there {were} only {v:.0f} DNS quer{y} in one minute", "count"),
    # network
    "distinct_dst_ports_5m": ("ports contacted on the destination in 5 minutes",
                              "{src_ip} contacted {v:.0f} port{s} on {dst}", "only {v:.0f} port{s} {were} contacted",
                              "count"),
    "distinct_dst_hosts_same_port_5m": ("hosts contacted on the same port in 5 minutes",
                                        "{src_ip} contacted {v:.0f} host{s} on port {port}",
                                        "only {v:.0f} host{s} {were} contacted on this port", "count"),
    "conn_count_src_5m": ("connections in 5 minutes", "there {were} {v:.0f} connection{s} in 5 minutes",
                          "there {were} only {v:.0f} connection{s} in 5 minutes", "count"),
    "failed_conn_ratio_5m": ("share of failed connections", "{pct} of connections failed",
                             "only {pct} of connections failed", "ratio"),
    "bytes_out_to_dst_1h": ("bytes sent to the destination in 1 hour (log10)",
                            "{bytes_out_1h_h} were sent to {dst_name} in an hour", "little data was sent to {dst_name}",
                            "number"),
    "bytes_out_total_1h": ("bytes sent in 1 hour (log10)", "the host sent a lot of data in an hour",
                           "the host did not send much data in an hour", "number"),
    "bytes_out_ratio": ("upload/download ratio (log10)", "far more data went out than came back",
                        "not much more data went out than came back", "number"),
    "dst_external": ("destination on the internet", "the destination is on the internet",
                     "the destination is not on the internet", "flag"),
    "dst_new_for_src": ("destination new for the source", "{src_ip} never contacted {dst} before",
                        "the destination is not known to be new for this source", "flag"),
    "beacon_score": ("regularity of connections (beaconing)", "connections to {dst_name} repeat at a regular interval",
                     "the connections show no regular interval", "ratio"),
    "non_standard_port": ("protocol on a non-standard port", "{protocol} runs on unusual port {port}",
                          "the port is not known to be unusual for this protocol", "flag"),
    "admin_port": ("remote-administration port", "port {port} is a remote-administration port",
                   "it is not an administration port", "flag"),
    "dst_threat_intel": ("destination in threat intelligence", "the destination is on a threat-intelligence list",
                         "the destination is not on threat lists", "flag"),
    # cloud
    "api_calls_10m": ("cloud API calls in 10 minutes", "{identity} made {v:.0f} API call{s} in 10 minutes",
                      "there {were} only {v:.0f} API call{s} in 10 minutes", "count"),
    "distinct_apis_1h": ("distinct API operations in 1 hour", "{identity} used {v:.0f} {different}API operation{s}",
                         "only {v:.0f} API operation{s} {were} used", "count"),
    "error_ratio_1h": ("share of failed API calls", "{pct} of the identity's API calls were denied",
                       "only {pct} of the identity's API calls were denied", "ratio"),
    "api_new_for_identity": ("API operation new for the identity", "{identity} never called {api} before",
                             "the operation is not known to be new for the identity", "flag"),
    "region_new_for_identity": ("region new for the identity", "{identity} never used region {region} before",
                                "no new region was seen for the identity", "flag"),
    "src_ip_new_for_identity": ("source IP new for the identity", "{identity} never called from {src_ip} before",
                                "no new source IP was seen for the identity", "flag"),
    "sensitive_api": ("security-sensitive API", "{api} changes identities, keys, logging or firewalls",
                      "the API is not known to be security-sensitive", "flag"),
    "dormant_days": ("days since the identity was last active (log10)",
                     "the identity had been dormant for {dormant_days} days",
                     "the identity is not known to have been dormant", "number"),
    "console_without_mfa": ("console login without MFA", "the console login used no MFA",
                            "the log does not show a console login without MFA", "flag"),
}


# From this value on the first phrase is true. Sizes are log10(1 + bytes), days are log10(1 + days).
TRUE_FROM = {"impossible_travel_kmh": 900.0, "parent_child_rarity": 0.5, "cmdline_entropy": 5.0, "cmdline_length": 2.7,
             "subdomain_entropy": 3.2, "subdomain_bytes_10m": 3.0, "bytes_out_to_dst_1h": 3.0,
             "bytes_out_total_1h": 7.0, "bytes_out_ratio": 0.78, "beacon_score": 0.85, "dormant_days": 0.3}
WHEN_NO = {"source_is_known_vpn_range"}                     # here the first phrase describes a no
AT_ZERO = {"bytes_out_ratio": "the log shows no upload",      # not every log counts bytes
           "bytes_out_to_dst_1h": "the log shows no data sent to {dst_name}",
           "bytes_out_total_1h": "the log shows no data sent by the host in an hour"}
FEW = 5


def _high(name: str, kind: str, value: float, raises: bool) -> bool:
    if name in TRUE_FROM:
        return value >= TRUE_FROM[name]
    if kind == "flag":
        return (value >= 0.5) != (name in WHEN_NO)
    # both phrases give the number; "only" is for a small one that spoke against an alert
    return value >= (0.5 if kind == "ratio" else FEW) or (raises and value > 0)


class _Safe(dict):
    def __missing__(self, key: str) -> str:
        return "?"


def human_bytes(n: Any) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "?"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def display_name(name: str, ctx: dict[str, Any] | None = None) -> str:
    entry = FEATURES.get(name)
    if not entry:
        return name.replace("_", " ")
    try:
        return entry[0].format_map(_Safe(ctx or {}))
    except (ValueError, KeyError):
        return entry[0]


def phrase(name: str, value: float, raises: bool, ctx: dict[str, Any] | None = None) -> str:
    entry = FEATURES.get(name)
    if not entry:
        return f"{name.replace('_', ' ')} = {value:g}"
    template = entry[1] if _high(name, entry[3], float(value), raises) else entry[2]
    if value == 0:
        template = AT_ZERO.get(name) or template.replace("only {v:.0f}", "no").replace("only {pct}", "none")
    values = _Safe(ctx or {})
    values["v"] = float(value)
    values["pct"] = f"{float(value) * 100:.0f}%"
    one = round(float(value)) == 1
    values.update(s="" if one else "s", es="" if one else "es", y="y" if one else "ies", were="was" if one else "were",
                  different="" if one else "different ")
    values["bytes_out_1h_h"] = human_bytes((ctx or {}).get("bytes_out_1h"))
    try:
        return template.format_map(values)
    except (ValueError, KeyError, TypeError):
        return entry[0]


def value_text(name: str, value: float) -> str:
    kind = FEATURES.get(name, ("", "", "", "number"))[3]
    if kind == "flag":
        return "yes" if value >= 0.5 else "no"
    if kind == "count":
        return f"{value:.0f}"
    if kind == "ratio":
        return f"{value:.2f}"
    return f"{value:.2f}"
