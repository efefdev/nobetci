"""
Updates move only between release tags (v2.1.0, ...), never to whatever is on
main. The admin sees the changes first, approves in Telegram, and can roll
back to the previous tag. An approval names the tag and its commit: if the
tag points elsewhere by the time it is applied, nothing is installed.
"""
import os
import re
import subprocess

from nobetci import __version__

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
SHA = re.compile(r"^[0-9a-f]{40}$")


def _git(*args, timeout=60):
    r = subprocess.run(["git", "-C", APP_DIR, *args], capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or f"git {args[0]} failed")
    return r.stdout.strip()


def _key(tag):
    m = TAG.match(tag)
    return tuple(int(x) for x in m.groups()) if m else None


def current():
    return f"v{__version__}"


def _fetch():
    _git("fetch", "--quiet", "--prune", "--prune-tags", "--tags", "--force", "origin")


def resolve(tag):
    """Commit a release tag points to."""
    if not _key(tag):
        raise ValueError(f"not a release tag: {tag}")
    return _git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")


def pin(tag):
    """'tag@sha', the form an approval stores."""
    return f"{tag}@{resolve(tag)}"


def split_pin(target):
    tag, _, sha = target.partition("@")
    if not _key(tag) or not SHA.match(sha):
        raise ValueError(f"not a pinned release: {target}")
    return tag, sha


def check():
    """Return (newest_tag, notes) or (None, '') when up to date."""
    _fetch()
    tags = [t for t in _git("tag", "--list", "v*").splitlines() if _key(t)]
    if not tags:
        return None, ""
    newest = max(tags, key=_key)
    if _key(newest) <= _key(current()):
        return None, ""
    try:
        notes = _git("log", "--no-merges", "--format=• %s", f"{current()}..{newest}")
    except RuntimeError:
        notes = ""
    lines = notes.splitlines()
    if len(lines) > 15:
        lines = lines[:15] + [f"… +{len(lines) - 15}"]
    return newest, "\n".join(lines)


def apply(target, state_dir):
    """
    Check out the approved commit, reinstall and restart; on failure go back to
    the commit that was running. Run detached (systemd-run), as it restarts the bot.
    """
    tag, sha = split_pin(target)
    _fetch()
    if resolve(tag) != sha:
        raise RuntimeError(f"{tag} no longer points to the approved commit {sha[:12]}, nothing installed")
    running_tag, running_sha = current(), _git("rev-parse", "HEAD")
    _git("checkout", "--quiet", "--detach", sha)
    try:
        _install()
    except Exception as exc:
        _git("checkout", "--quiet", "--detach", running_sha)
        try:
            _install()
        except Exception as again:
            raise RuntimeError(f"{tag} failed ({exc}); restoring {running_tag} also failed ({again})") from exc
        raise RuntimeError(f"{tag} failed, {running_tag} restored: {exc}") from exc
    with open(os.path.join(state_dir, "previous_version"), "w") as f:
        f.write(f"{running_tag}@{running_sha}")


def _install():
    subprocess.run(["/usr/bin/python3", "-I", os.path.join(APP_DIR, "install.py"), "--upgrade"],
                   check=True, timeout=900)


def previous(state_dir):
    """The pinned release that ran before the last update ('tag@sha'), or None."""
    try:
        with open(os.path.join(state_dir, "previous_version")) as f:
            value = f.read().strip()
    except OSError:
        return None
    try:
        split_pin(value)
        return value
    except ValueError:
        pass
    # Written by 2.0.x as a bare tag: pin it to what the tag points to now
    if _key(value):
        try:
            return pin(value)
        except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired):
            return None
    return None


def spawn(target):
    """Start apply() outside the bot's own service so the restart cannot kill it."""
    split_pin(target)
    subprocess.Popen(["systemd-run", "--unit", "nobetci-update", "--collect", "--quiet",
                      "/usr/local/bin/nobetci", "update", "--apply", target])
