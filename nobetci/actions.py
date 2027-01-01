"""
The only things Nöbetçi can do to the server. Telegram buttons carry an
action name and an id, never a shell command, so nothing outside this file
can be executed from a chat.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta

from nobetci import db, firewall
from nobetci.ipcheck import Protection, parse_ip

PENDING_TTL = timedelta(hours=12)
ACTIONS = {"ban", "update", "rollback"}


@dataclass
class Result:
    status: str          # done | already | protected | invalid | error | not_banned
    ip: str = ""
    detail: str = ""
    edge: bool = False


class Actions:
    def __init__(self, config):
        self.config = config
        self.db_path = config["DB_PATH"]
        self.blocklist = config["BLOCKLIST_PATH"]
        self.protection = Protection(config)
        self.cloudflare = firewall.Cloudflare(config)

    # BAN / UNBAN

    def ban(self, ip_text, duration, reason, rule_id="MANUAL", automatic=False):
        ip = parse_ip(ip_text)
        if ip is None:
            return Result("invalid", ip_text)
        ip = str(ip)
        why = self.protection.reason(ip)
        if why:
            return Result("protected", ip, why)
        expiry = (datetime.now() + duration).strftime(db.TIME_FMT) if duration else None
        with firewall.blocklist_lock(self.blocklist):
            if ip in firewall.banned_ips(self.blocklist):
                return self._extend(ip, expiry, reason, rule_id, automatic)
            try:
                firewall.nginx_ban(self.blocklist, ip)
            except Exception as exc:
                return Result("error", ip, str(exc))

            edge_id = None
            if self.cloudflare.enabled:
                try:
                    edge_id = self.cloudflare.block(ip, f"{rule_id} {reason}")
                except Exception as exc:
                    print(f"Cloudflare block failed for {ip}: {exc}")
            try:
                self._record(ip, reason, rule_id, automatic, expiry, edge_id)
            except Exception as exc:
                # No ban without a record: a ban the database does not know would never expire
                self._undo_ban(ip, edge_id)
                return Result("error", ip, f"database: {exc}")
        return Result("done", ip, edge=bool(edge_id))

    def _record(self, ip, reason, rule_id, automatic, expiry, edge_id):
        with db.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO ban_log (timestamp, ip, reason, rule_id, automatic, expiry, active, edge_rule_id)"
                " VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                (db.now(), ip, reason[:200], rule_id, int(automatic), expiry, edge_id))

    def _undo_ban(self, ip, edge_id):
        try:
            firewall.nginx_unban(self.blocklist, ip)
        except Exception as exc:
            print(f"Rollback of the nginx ban failed for {ip}: {exc}")
        if edge_id:
            try:
                self.cloudflare.unblock(edge_id)
            except Exception as exc:
                print(f"Rollback of the Cloudflare ban failed for {ip}: {exc}")

    def _extend(self, ip, expiry, reason, rule_id, automatic):
        """The IP is already in the file: a longer or permanent ban still has to count."""
        with db.connect(self.db_path) as conn:
            active = conn.execute("SELECT expiry, edge_rule_id FROM ban_log WHERE ip=? AND active=1 ORDER BY id DESC",
                                  (ip,)).fetchall()
        now = db.now()
        rows = [r for r in active if r["expiry"] is None or r["expiry"] > now]
        if rows:
            # Repeat hits from a banned IP do not stretch its automatic ban run after run
            if automatic or any(r["expiry"] is None for r in rows):
                return Result("already", ip)
            if expiry is not None and expiry <= max(r["expiry"] for r in rows):
                return Result("already", ip)
        # The Cloudflare rule of an older row carries over, so the last unban removes it
        edge_id = next((r["edge_rule_id"] for r in active if r["edge_rule_id"]), None)
        try:
            self._record(ip, reason, rule_id, automatic, expiry, edge_id)
        except Exception as exc:
            return Result("error", ip, f"database: {exc}")
        return Result("done", ip, "extended", edge=bool(edge_id))

    def unban(self, ip_text):
        ip = parse_ip(ip_text)
        if ip is None:
            return Result("invalid", ip_text)
        ip = str(ip)
        with firewall.blocklist_lock(self.blocklist):
            return self._unban_locked(ip)

    def _unban_locked(self, ip):
        with db.connect(self.db_path) as conn:
            rows = conn.execute("SELECT id, edge_rule_id FROM ban_log WHERE ip=? AND active=1", (ip,)).fetchall()
        try:
            removed = firewall.nginx_unban(self.blocklist, ip)
        except Exception as exc:
            return Result("error", ip, str(exc))
        failed = self._edge_unblock({r["edge_rule_id"] for r in rows if r["edge_rule_id"]}, ip)
        with db.connect(self.db_path) as conn:
            for row in rows:
                conn.execute("UPDATE ban_log SET active=0, unbanned_at=?, edge_pending=? WHERE id=?",
                             (db.now(), int(row["edge_rule_id"] in failed), row["id"]))
        detail = "edge_pending" if failed else ""
        return Result("done" if removed or rows else "not_banned", ip, detail)

    def _edge_unblock(self, rule_ids, ip):
        """Remove Cloudflare rules; returns the ids that could not be removed (retried by expire)."""
        failed = set()
        for rule_id in rule_ids:
            if not self.cloudflare.enabled:
                failed.add(rule_id)
                continue
            try:
                if not self.cloudflare.unblock(rule_id):
                    failed.add(rule_id)
            except Exception as exc:
                print(f"Cloudflare unblock failed for {ip}: {exc}")
                failed.add(rule_id)
        return failed

    def retry_edge(self):
        """Cloudflare rules whose removal failed earlier."""
        with db.connect(self.db_path) as conn:
            rows = conn.execute("SELECT id, ip, edge_rule_id FROM ban_log WHERE edge_pending=1").fetchall()
        for row in rows:
            if not self._edge_unblock({row["edge_rule_id"]}, row["ip"]):
                with db.connect(self.db_path) as conn:
                    conn.execute("UPDATE ban_log SET edge_pending=0 WHERE edge_rule_id=?", (row["edge_rule_id"],))

    def expire(self):
        """Lift every ban whose expiry has passed; returns the IPs."""
        with db.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT DISTINCT ip FROM ban_log WHERE active=1 AND expiry IS NOT NULL AND expiry <= ?",
                (db.now(),)).fetchall()
        lifted = []
        for row in rows:
            with firewall.blocklist_lock(self.blocklist):
                # A longer, newer ban on the same IP wins
                with db.connect(self.db_path) as conn:
                    longer = conn.execute(
                        "SELECT 1 FROM ban_log WHERE ip=? AND active=1 AND (expiry IS NULL OR expiry > ?)",
                        (row["ip"], db.now())).fetchone()
                    if longer:
                        conn.execute("UPDATE ban_log SET active=0 WHERE ip=? AND active=1 AND expiry <= ?",
                                     (row["ip"], db.now()))
                        continue
                if self._unban_locked(row["ip"]).status == "done":
                    lifted.append(row["ip"])
        self.retry_edge()
        return lifted

    def active_bans(self):
        """Bans that are really in the nginx file, newest first, with expiry."""
        in_file = set(firewall.banned_ips(self.blocklist))
        with db.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT ip, reason, rule_id, expiry, timestamp FROM ban_log WHERE active=1 ORDER BY id DESC"
            ).fetchall()
            stale = {r["ip"] for r in rows} - in_file
            for ip in stale:
                conn.execute("UPDATE ban_log SET active=0 WHERE ip=? AND active=1", (ip,))
        seen, bans = set(), []
        for r in rows:
            if r["ip"] in in_file and r["ip"] not in seen:
                seen.add(r["ip"])
                bans.append(dict(r))
        for ip in sorted(in_file - seen):
            bans.append({"ip": ip, "reason": "", "rule_id": "", "expiry": None, "timestamp": ""})
        return bans

    # PROPOSALS (Approve / Reject buttons)

    def propose(self, action, target, reason, duration=""):
        assert action in ACTIONS
        with db.connect(self.db_path) as conn:
            cur = conn.execute(
                "INSERT INTO pending_commands (timestamp, command, reason, chat_id, status, action, target, duration)"
                " VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)",
                (db.now(), f"{action} {target}", reason[:200], self.config["TELEGRAM_CHAT_ID"],
                 action, target, duration))
            return cur.lastrowid

    def has_open_ban_proposal(self, ip, seconds):
        """Is a proposal to ban this IP for at least that long still waiting for an answer?"""
        with db.connect(self.db_path) as conn:
            return conn.execute(
                "SELECT 1 FROM pending_commands WHERE status='pending' AND action='ban' AND target=?"
                " AND CAST(duration AS INTEGER) >= ? AND timestamp > ?",
                (ip, seconds, (datetime.now() - PENDING_TTL).strftime(db.TIME_FMT))).fetchone() is not None

    def take_pending(self, pending_id, status):
        """Atomically move a pending proposal to status; returns it or None."""
        with db.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT id, timestamp, action, target, duration, reason FROM pending_commands"
                " WHERE id=? AND status='pending' AND action IS NOT NULL", (pending_id,)).fetchone()
            if not row:
                return None
            if datetime.now() - datetime.strptime(row["timestamp"], db.TIME_FMT) > PENDING_TTL:
                conn.execute("UPDATE pending_commands SET status='expired' WHERE id=?", (pending_id,))
                return None
            cur = conn.execute("UPDATE pending_commands SET status=? WHERE id=? AND status='pending'",
                               (status, pending_id))
            return dict(row) if cur.rowcount == 1 else None

    def log_command(self, command, reason, result):
        with db.connect(self.db_path) as conn:
            conn.execute(
                "INSERT INTO command_history (timestamp, command, reason, result, approved_by) VALUES (?,?,?,?,?)",
                (db.now(), command, reason, result[:2000], "telegram"))
