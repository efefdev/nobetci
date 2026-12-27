"""nobetci <command>: one entry point for the timers, the bot and the admin."""
import argparse
import sys

from nobetci import __version__
from nobetci.config import load_config


def main(argv=None):
    parser = argparse.ArgumentParser(prog="nobetci", description="Nöbetçi server watchman")
    parser.add_argument("--version", action="version", version=f"nobetci {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("listen", help="run the Telegram bot")
    sub.add_parser("analyze", help="one analysis run (rules, bans, AI, alerts)")
    sub.add_parser("expire", help="lift bans whose time is up")
    sub.add_parser("report", help="send the daily report")
    sub.add_parser("audit", help="print the hardening audit")
    sub.add_parser("check", help="check the configuration")
    sub.add_parser("cloudflare-ips", help="refresh the nginx real-IP list from Cloudflare")
    p = sub.add_parser("ban", help="ban an IP")
    p.add_argument("ip")
    p.add_argument("duration", nargs="?", default="7d")
    p.add_argument("reason", nargs="*", default=["manual"])
    p = sub.add_parser("unban", help="unban an IP")
    p.add_argument("ip")
    p = sub.add_parser("update", help="check for or apply a release")
    p.add_argument("--apply", metavar="TAG")
    args = parser.parse_args(argv)

    config = load_config()

    if args.command == "listen":
        from nobetci.bot import Bot
        Bot(config).run()
    elif args.command == "analyze":
        from nobetci import pipeline
        detections, ai_text, threats, alerts = pipeline.run(config)
        print(f"detections={len(detections)} ai_threats={len(threats)} alerts={len(alerts)}"
              f" ai={'ok' if ai_text is not None else 'off/failed'}")
    elif args.command == "expire":
        from nobetci import pipeline
        pipeline.expire(config)
    elif args.command == "report":
        from nobetci import pipeline
        pipeline.daily_report(config)
    elif args.command == "audit":
        import html
        import re
        from nobetci import audit
        from nobetci.i18n import translator
        text = audit.format_report(audit.run(config), translator(config.get("LANG")), config.get("LANG"))
        print(html.unescape(re.sub(r"</?\w+>", "", text)))
    elif args.command == "check":
        return check(config)
    elif args.command == "cloudflare-ips":
        from nobetci import cloudflare_ips
        cloudflare_ips.refresh()
    elif args.command in ("ban", "unban"):
        from nobetci import db
        from nobetci.actions import Actions
        from nobetci.durations import parse_duration
        db.init(config["DB_PATH"])
        actions = Actions(config)
        if args.command == "ban":
            result = actions.ban(args.ip, parse_duration(args.duration), " ".join(args.reason), "CLI")
        else:
            result = actions.unban(args.ip)
        print(result.status, result.ip, result.detail)
        return 0 if result.status in ("done", "already", "not_banned") else 1
    elif args.command == "update":
        from nobetci import updater
        if args.apply:
            return apply_update(config, args.apply)
        else:
            tag, notes = updater.check()
            print(f"{tag}\n{notes}" if tag else f"up to date: {updater.current()}")
    return 0


def apply_update(config, target):
    """Run by systemd-run: the bot is restarted meanwhile, so the result is sent from here."""
    from nobetci import updater
    from nobetci.i18n import translator
    from nobetci.telegram import Telegram
    t = translator(config.get("LANG"))
    tg = Telegram(config["TELEGRAM_BOT_TOKEN"], config["TELEGRAM_CHAT_ID"])
    tag = target.partition("@")[0]
    try:
        updater.apply(target, config["STATE_DIR"])
    except Exception as exc:
        print(f"update failed: {exc}")
        tg.send(t("update_failed", e=exc))
        return 1
    tg.send(t("update_done", v=tag))
    print(f"updated to {tag}")
    return 0


def config_problems(config):
    """Values that would silently be ignored or break a run."""
    import ipaddress
    from nobetci.durations import parse_duration
    problems = []
    for key in ("WHITELIST", "SERVER_IP"):
        for entry in config.list(key):
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                problems.append(f"{key}: '{entry}' is not an IP or CIDR and is ignored")
    try:
        parse_duration(config.get("TRAP_BAN", "30d"))
    except ValueError:
        problems.append(f"TRAP_BAN: '{config.get('TRAP_BAN')}' is not a duration (30d is used)")
    return problems


def recent_cloudflare_lines(config, hours=1):
    from datetime import datetime, timedelta
    from nobetci import logs
    from nobetci.ipcheck import Protection
    batch = logs.collect(config, datetime.now() - timedelta(hours=hours), Protection(config))
    return len(batch.proxied)


def check(config):
    import subprocess
    from nobetci import audit, db, firewall
    from nobetci.ai import AI, transport_ok
    from nobetci.config import find_config_path
    problems, notes = [], []
    path = find_config_path()
    if not path:
        problems.append("config file not found (/etc/nobetci/config.env)")
    else:
        bad = audit.config_file_problems(path)
        if bad:
            problems.append(f"{path} is not root-only ({', '.join(bad)}): chown root:root, chmod 600")
    for key in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
        if not config.get(key) or "your_" in config.get(key, ""):
            problems.append(f"{key} is not set")
    problems += config_problems(config)
    try:
        db.init(config["DB_PATH"])
    except OSError as exc:
        problems.append(f"database: {exc}")
    ai = AI(config)
    if config.ai_base_url and not transport_ok(config.ai_base_url):
        problems.append(f"AI_BASE_URL {config.ai_base_url} is not HTTPS: logs would travel in clear text, AI is off")
    if not ai.enabled:
        print("note: AI is off (no API key or models); the rule engine still runs")
    else:
        print(f"AI: {config.get('AI_PROVIDER')} at {ai.base_url}")
        results = ai.probe()
        for model, reason in results:
            print(f"  {'ok  ' if reason is None else 'FAIL'} {model}" + (f": {reason}" if reason else ""))
        if all(reason for _, reason in results):
            problems.append("no AI model answered; fix AI_API_KEY / AI_MODELS / AI_BASE_URL (rules still run)")
    included = firewall.blocklist_included(config["BLOCKLIST_PATH"])
    if included is False:
        problems.append(f"nginx does not include {config['BLOCKLIST_PATH']}: bans would have no effect."
                        f" Add 'include {config['BLOCKLIST_PATH']};' to your server block(s).")
    elif included is None:
        notes.append("could not run 'nginx -T': it is unknown whether bans take effect")
    try:
        nginx_t = subprocess.run(["nginx", "-T"], capture_output=True, text=True, timeout=20)
        nginx_t = nginx_t.stdout if nginx_t.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        nginx_t = ""
    proxied = recent_cloudflare_lines(config)
    real_ip = firewall.real_ip_problems(nginx_t) if nginx_t else []
    if proxied:
        problems.append(f"{proxied} access log lines in the last hour come from Cloudflare addresses:"
                        " the web rules cannot see the visitors. Enable real IP:"
                        " systemctl enable --now nobetci-cloudflare-ips.timer")
    if proxied or "CF-Connecting-IP" in nginx_t:
        problems += [f"nginx: {p}" for p in real_ip]
    for n in notes:
        print(f"note: {n}")
    for p in problems:
        print(f"problem: {p}")
    if not problems:
        print("ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
