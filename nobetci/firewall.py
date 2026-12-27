"""
Where bans are applied: the nginx deny list (always) and Cloudflare's edge
(when CF_API_TOKEN is set). All writes are atomic and nginx is tested before
it is reloaded, so a bad file never takes the site down. Every change runs
under blocklist_lock(), so two processes cannot lose each other's bans.
"""
import fcntl
import os
import re
import subprocess
import tempfile
from contextlib import contextmanager

from nobetci import net

HEADER = "# Nöbetçi blocked IPs. Managed automatically, do not edit by hand.\n"


class FirewallError(Exception):
    pass


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return HEADER


def banned_ips(path):
    ips = []
    for line in _read(path).splitlines():
        line = line.strip()
        if line.startswith("deny ") and line.endswith(";"):
            ips.append(line[5:-1].strip())
    return ips


@contextmanager
def blocklist_lock(path):
    """Exclusive lock shared by the bot, the timers and the CLI."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    lock_path = os.path.join(directory, "." + os.path.basename(path) + ".lock")
    with open(lock_path, "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def _write_raw(path, body):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".nobetci-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(body)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def _write(path, ips):
    _write_raw(path, HEADER + "".join(f"deny {ip};\n" for ip in ips) + "allow all;\n")


def _reload_nginx():
    test = subprocess.run(["nginx", "-t"], capture_output=True, text=True)
    if test.returncode != 0:
        raise FirewallError(test.stderr.strip().splitlines()[-1] if test.stderr.strip() else "nginx -t failed")
    reload = subprocess.run(["systemctl", "reload", "nginx"], capture_output=True, text=True)
    if reload.returncode != 0:
        raise FirewallError(reload.stderr.strip()[-300:] or "systemctl reload nginx failed")


def _apply(path, ips):
    """Write the list and reload nginx; on any failure the old file is put back."""
    existed = os.path.exists(path)
    before = _read(path) if existed else None
    _write(path, ips)
    try:
        _reload_nginx()
    except BaseException as exc:
        if before is None:
            os.remove(path)
        else:
            _write_raw(path, before)
        if isinstance(exc, FirewallError):
            raise
        raise FirewallError(f"{type(exc).__name__}: {exc}") from exc


def nginx_ban(path, ip):
    """Add ip; returns False when it was already there. Call under blocklist_lock()."""
    ips = banned_ips(path)
    if ip in ips:
        return False
    _apply(path, ips + [ip])
    return True


def nginx_unban(path, ip):
    """Remove ip; returns False when it was not there. Call under blocklist_lock()."""
    ips = banned_ips(path)
    if ip not in ips:
        return False
    _apply(path, [i for i in ips if i != ip])
    return True


def blocklist_included(path):
    """True/False when nginx -T could be read, None when nginx is not available."""
    try:
        r = subprocess.run(["nginx", "-T"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return f"# configuration file {path}:" in r.stdout


def real_ip_problems(nginx_t):
    """Problems with Cloudflare real-IP in `nginx -T` output; [] when it looks right."""
    import ipaddress
    sources = re.findall(r"^\s*set_real_ip_from\s+([^;\s]+)\s*;", nginx_t, re.M)
    header = re.search(r"^\s*real_ip_header\s+CF-Connecting-IP\s*;", nginx_t, re.M | re.I)
    problems = []
    if not header or not sources:
        problems.append("real_ip_header CF-Connecting-IP / set_real_ip_from is not configured")
    for src in sources:
        try:
            net_ = ipaddress.ip_network(src, strict=False)
        except ValueError:
            continue  # unix: and host names are nginx's business
        if net_.prefixlen < (8 if net_.version == 4 else 16):
            problems.append(f"set_real_ip_from {src} trusts the forwarded IP from far too many addresses")
    return problems


class Cloudflare:
    """IP Access Rules at zone (CF_ZONE_ID) or account (CF_ACCOUNT_ID) level."""

    API = "https://api.cloudflare.com/client/v4"

    def __init__(self, config):
        self.token = config.get("CF_API_TOKEN", "")
        if config.get("CF_ZONE_ID"):
            self.base = f"{self.API}/zones/{config['CF_ZONE_ID']}/firewall/access_rules/rules"
        elif config.get("CF_ACCOUNT_ID"):
            self.base = f"{self.API}/accounts/{config['CF_ACCOUNT_ID']}/firewall/access_rules/rules"
        else:
            self.base = ""

    @property
    def enabled(self):
        return bool(self.token and self.base)

    def _headers(self):
        return {"Authorization": f"Bearer {self.token}"}

    def block(self, ip, note):
        target = "ip6" if ":" in ip else "ip"
        reply = net.request_json(self.base, {
            "mode": "block",
            "configuration": {"target": target, "value": ip},
            "notes": f"nobetci: {note}"[:500],
        }, headers=self._headers(), timeout=15, resend=False)
        if not reply.get("success"):
            raise FirewallError(str(reply.get("errors")))
        return reply["result"]["id"]

    def unblock(self, rule_id):
        reply = net.request_json(f"{self.base}/{rule_id}", headers=self._headers(), method="DELETE", timeout=15)
        return bool(reply.get("success"))
