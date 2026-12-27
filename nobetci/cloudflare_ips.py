"""Keep nginx's set_real_ip_from list in sync with Cloudflare's published ranges."""
import ipaddress
import os
import subprocess
import tempfile

from nobetci import net
from nobetci.ipcheck import CLOUDFLARE_RANGES

CONF_FILE = "/etc/nginx/conf.d/cloudflare-real-ip.conf"


def render(ranges):
    lines = ["# Cloudflare IP ranges - restore real visitor IP (managed by nobetci)"]
    lines += [f"set_real_ip_from {r};" for r in ranges]
    lines += ["real_ip_header CF-Connecting-IP;", "real_ip_recursive on;"]
    return "\n".join(lines) + "\n"


# nginx trusts CF-Connecting-IP from every listed range, so a bad feed (0.0.0.0/0,
# private space) would let anyone forge their source address
PREFIX_BOUNDS = {4: (8, 24), 6: (16, 48)}
MIN_PER_FAMILY = {4: 8, 6: 4}
MAX_PER_FAMILY = 64
MIN_KNOWN_SHARE = 0.8


def validate(ranges):
    """Return the deduplicated, sorted list or raise RuntimeError."""
    nets = {}
    for text in ranges:
        try:
            net_ = ipaddress.ip_network(text.strip(), strict=True)
        except ValueError as exc:
            raise RuntimeError(f"invalid range {text!r}: {exc}") from None
        low, high = PREFIX_BOUNDS[net_.version]
        if not low <= net_.prefixlen <= high:
            raise RuntimeError(f"implausible prefix length: {net_}")
        if not net_.network_address.is_global or net_.is_multicast or not net_.broadcast_address.is_global:
            raise RuntimeError(f"non-public range: {net_}")
        nets[str(net_)] = net_
    for version in (4, 6):
        count = sum(1 for n in nets.values() if n.version == version)
        if not MIN_PER_FAMILY[version] <= count <= MAX_PER_FAMILY:
            raise RuntimeError(f"implausible number of IPv{version} ranges: {count}")
    known = set(CLOUDFLARE_RANGES)
    if len(known & set(nets)) < MIN_KNOWN_SHARE * len(known):
        raise RuntimeError("the list differs too much from the known Cloudflare ranges")
    return sorted(nets, key=lambda r: (nets[r].version, nets[r]))


def fetch():
    ranges = []
    for url in ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"):
        ranges += net.get_text(url).split()
    try:
        return validate(ranges)
    except RuntimeError as exc:
        raise RuntimeError(f"Cloudflare list rejected, refusing to write: {exc}") from None


def refresh(path=CONF_FILE):
    content = render(fetch())
    try:
        with open(path) as f:
            if f.read() == content:
                print("No changes in Cloudflare IPs.")
                return False
    except FileNotFoundError:
        pass
    before = None
    if os.path.exists(path):
        with open(path) as f:
            before = f.read()
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".nobetci-")
    with os.fdopen(fd, "w") as f:
        f.write(content)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    if subprocess.run(["nginx", "-t"], capture_output=True).returncode != 0:
        if before is None:
            os.remove(path)
        else:
            with open(path, "w") as f:
                f.write(before)
        raise RuntimeError("nginx -t failed, change reverted")
    subprocess.run(["systemctl", "reload", "nginx"])
    print("Cloudflare IPs updated and nginx reloaded.")
    return True
