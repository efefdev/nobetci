"""
Rule engine. Every rule is evaluated per source IP, so every detection knows
whom it is about, and the ban decision never relies on the AI.

A web request alone does not prove that its sender meant it: an image or link
on any other site makes a visitor's browser ask this server for /.env. Requests
a browser could have sent are therefore never banned automatically, only
proposed in Telegram. The referrer would not settle it, as that page can hide it.
"""
import posixpath
import re
import urllib.parse
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

from nobetci.durations import parse_duration
from nobetci.ipcheck import IP_PATTERN, parse_ip

# Quoted fields may hold \" or \\ (escape=json); escape=none leaves bare quotes,
# which only the lenient form below can read
_QUOTED = r'"((?:[^"\\]|\\.)*)"'
_ACCESS = re.compile(rf'^(\S+) \S+ \S+ \[[^\]]+\] {_QUOTED} (\d{{3}}) \S+(?: {_QUOTED} {_QUOTED})?')
_ACCESS_LENIENT = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(.*?)" (\d{3}) (?:\d+|-)(?: "(.*)" "(.*)")?$')
# Only escapes nginx writes; any other backslash (..\..\ probes) is kept
_ESCAPE = re.compile(r'\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|["\\/nrtbf])')
# The real source is the last "from <ip> port <n>": the user name comes first
# and may itself contain "from 1.2.3.4"
_SSH_FROM_PORT = re.compile(rf"from ({IP_PATTERN}) port \d+")
_SSH_FROM = re.compile(rf"from ({IP_PATTERN})")
_UFW_SRC = re.compile(rf"SRC=({IP_PATTERN})")
# Clients that follow links or load images somebody else chose: browsers, apps,
# crawlers and link previews. A page cannot change the user agent of its visitors
_FOLLOWS_LINKS = re.compile(
    r"mozilla/|opera/|dalvik/|okhttp|cfnetwork|bot\b|crawl|spider|preview|externalhit|whatsapp", re.IGNORECASE)
# OPTIONS too: it is the preflight a browser sends before it refuses any other method
_CROSS_SITE_METHODS = {"GET", "HEAD", "POST", "OPTIONS"}
# A cmd= parameter is ordinary on many sites, so its value has to look like a shell command.
# The repeats are bounded: a crafted request line must not slow the run down
_SHELL_VALUE = (
    r"(?:[^&\s]{0,64}[;|`(]\s{0,8})?(?:/\S{0,64}/)?"
    r"(?:(?:id|whoami|uname|ls|ifconfig|ipconfig|netstat)(?=[\s;|&)`]|$)|"
    r"(?:cat|type|head|tail|echo|find|ping|nslookup|curl|wget|nc|ncat|netcat|bash|sh|cmd|powershell|pwsh|certutil|"
    r"python[\d.]*|perl|php|ruby|rm|chmod)(?:\.exe)?\s+(?!HTTP/))")


@dataclass
class Rule:
    id: str
    name: str
    severity: str
    source: str            # access | auth | firewall
    pattern: str
    threshold: int
    action: str            # BAN (automatic) | ASK (Telegram approval) | LOG
    ban: str = "1d"
    field: str = "request"  # access only: request | agent | line

    def __post_init__(self):
        self.regex = re.compile(self.pattern, re.IGNORECASE)


RULES = [
    Rule("BRUTE_FORCE_SSH", "SSH brute force", "CRITICAL", "auth",
         r"Failed password for", 5, "BAN", "7d"),
    Rule("INVALID_USER_SSH", "SSH invalid user", "HIGH", "auth",
         r"Invalid user", 3, "BAN", "1d"),
    Rule("SQL_INJECTION", "SQL injection", "CRITICAL", "access",
         r"(union(\s|/\*.*?\*/)+select|'\s*or\s*'?1'?\s*=\s*'?1|drop\s+table|information_schema|sleep\(\d|benchmark\()", 1, "BAN", "7d"),
    Rule("WEBSHELL", "Webshell probe", "CRITICAL", "access",
         rf"(/shell\.php|[?&](cmd|exec)={_SHELL_VALUE}|system\(|passthru\(|/c99\.php|/r57\.php|/webshell)", 1, "BAN", "90d"),
    Rule("PATH_TRAVERSAL", "Path traversal", "HIGH", "access",
         r"((\.\./){2,}|(\.\.\\){2,}|/etc/passwd|/proc/self/environ)", 1, "BAN", "7d"),
    # Only the user agent: one hit may be a whole NAT, so the ban is short
    Rule("SCANNER", "Attack tool", "HIGH", "access",
         r"(sqlmap|nikto|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan)", 1, "BAN", "1d", field="agent"),
    Rule("XSS", "XSS attempt", "HIGH", "access",
         r"(<script|javascript:|onerror\s*=|onload\s*=|document\.cookie)", 1, "ASK", "1d"),
    Rule("SENSITIVE_FILE", "Sensitive file probe", "MEDIUM", "access",
         r"(/\.env|/\.git/|wp-config|id_rsa|/\.htaccess|/\.htpasswd)", 3, "ASK", "7d"),
    Rule("PORT_SCAN", "Port scan", "LOW", "firewall",
         r"SYN", 50, "LOG"),
    Rule("HTTP_FLOOD", "Request flood", "HIGH", "access",
         r".", 300, "ASK", "1d", field="line"),
]

SEVERITY_ORDER = ["CLEAN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass
class Detection:
    rule_id: str
    name: str
    severity: str
    ip: str
    count: int
    action: str
    ban: timedelta | None
    sample: str
    cross_site: bool = False  # would be a ban, but another site may have caused every request


def decode(text):
    # Twice, because scanners double-encode (%252e%252e)
    return urllib.parse.unquote_plus(urllib.parse.unquote(text))


def unescape(text):
    """Undo nginx log escaping (\\xHH by default, \\" \\\\ \\uHHHH with escape=json)."""
    def one(m):
        code = m.group(1)
        if len(code) > 1:
            return chr(int(code[1:], 16))
        return {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}.get(code, code)
    return _ESCAPE.sub(one, text)


def parse_access(line):
    m = _ACCESS.match(line) or _ACCESS_LENIENT.match(line)
    if not m:
        return None
    raw = unescape(m.group(2))
    agent = None if m.group(5) is None else unescape(m.group(5))
    return {"ip": m.group(1), "request": decode(raw), "status": m.group(3),
            "agent": agent or "", "line": line, "cross_site": may_be_cross_site(raw, agent)}


def may_be_cross_site(raw, agent):
    """Could a page on another site have made its visitor send this request?

    raw is the request line before percent-decoding; agent is None if the log does not record it.
    """
    method, _, target = raw.partition(" ")
    if method not in _CROSS_SITE_METHODS:
        return False
    # Browsers resolve . and .. segments, also written as %2e, before they send anything
    path = re.split(r"[?# ]", target, maxsplit=1)[0]
    if any(re.sub("%2e", ".", part, flags=re.IGNORECASE) in (".", "..") for part in re.split(r"[/\\]", path)):
        return False
    return agent is None or bool(_FOLLOWS_LINKS.search(agent))


def normalize_path(target):
    """The path nginx would serve: no scheme/host, merged slashes, ./.. resolved, lower case."""
    target = target.split("?", 1)[0].split("#", 1)[0]
    m = re.match(r"(?i)^[a-z][a-z0-9+.-]*://[^/]*", target)
    if m:
        target = target[m.end():]
    target = "/" + target.replace("\\", "/").lstrip("/")
    target = re.sub(r"/+", "/", target)
    trailing = target.endswith("/") and target != "/"
    target = posixpath.normpath(target)
    target = "/" + target.lstrip("/")
    if trailing and target != "/":
        target += "/"
    return target.lower()


def _path(request):
    parts = request.split(" ")
    target = parts[1] if len(parts) > 1 else request
    return normalize_path(target)


def trap_rule(config):
    paths = [normalize_path(p) for p in config.list("TRAP_PATHS")]
    if not paths:
        return None, []
    ban = config.get("TRAP_BAN", "30d")
    try:
        parse_duration(ban)
    except ValueError:
        # A typo in TRAP_BAN must not stop the whole analysis; `nobetci check` reports it
        ban = "30d"
    return Rule("TRAP", "Trap URL", "CRITICAL", "access", r"$^", 1, "BAN", ban), paths


def ssh_source(line):
    """Source IP of an sshd line, or None."""
    found = _SSH_FROM_PORT.findall(line) or _SSH_FROM.findall(line)
    return found[-1] if found else None


def apply(logs, config):
    """Return detections for this batch of logs."""
    counts = defaultdict(lambda: [0, ""])
    deliberate = defaultdict(int)  # the hits among them that no other site can have caused
    trap, trap_paths = trap_rule(config)
    access = [a for a in (parse_access(l) for l in logs.access) if a]

    for rule in RULES:
        if rule.source == "access":
            for entry in access:
                if rule.regex.search(entry[rule.field]):
                    hit = counts[(rule.id, entry["ip"])]
                    hit[0] += 1
                    hit[1] = hit[1] or entry["request"][:200]
                    # A tool that names itself in the user agent is no visitor's browser
                    deliberate[(rule.id, entry["ip"])] += rule.field == "agent" or not entry["cross_site"]
        else:
            lines = logs.auth if rule.source == "auth" else logs.firewall
            for line in lines:
                if rule.regex.search(line):
                    if rule.source == "auth":
                        source = ssh_source(line)
                    else:
                        m = _UFW_SRC.search(line)
                        source = m.group(1) if m else None
                    if source:
                        hit = counts[(rule.id, source)]
                        hit[0] += 1
                        hit[1] = hit[1] or line[-200:]

    if trap:
        for entry in access:
            path = _path(entry["request"])
            if any(path == p or path.startswith(p.rstrip("/") + "/") or path.rstrip("/") == p.rstrip("/")
                   for p in trap_paths):
                hit = counts[("TRAP", entry["ip"])]
                hit[0] += 1
                hit[1] = hit[1] or entry["request"][:200]
                deliberate[("TRAP", entry["ip"])] += not entry["cross_site"]

    by_id = {r.id: r for r in RULES}
    if trap:
        by_id["TRAP"] = trap
    detections = []
    for (rule_id, ip), (count, sample) in counts.items():
        rule = by_id[rule_id]
        if count < rule.threshold or parse_ip(ip) is None:
            continue
        cross_site = (rule.action == "BAN" and rule.source == "access"
                      and deliberate[(rule_id, ip)] < rule.threshold)
        detections.append(Detection(rule.id, rule.name, rule.severity, ip, count,
                                    "ASK" if cross_site else rule.action,
                                    parse_duration(rule.ban) if rule.action != "LOG" else None, sample, cross_site))
    detections.sort(key=lambda d: (-SEVERITY_ORDER.index(d.severity), -d.count))
    return detections


def highest(detections):
    best = "CLEAN"
    for d in detections:
        if SEVERITY_ORDER.index(d.severity) > SEVERITY_ORDER.index(best):
            best = d.severity
    return best
