<p align="center">
  <img src="site/img/nobetci-mark.webp" alt="nobetci logo: a green glass shield with an open eye" width="160">
</p>

<h1 align="center">nobetci</h1>

<p align="center">
  <b>A self-hosted watchman for Linux servers running nginx, controlled from Telegram.</b><br>
  <a href="https://nobetci.efef.dev">nobetci.efef.dev</a> · <a href="#türkçe">Türkçe</a> · MIT
</p>

nobetci ("the one on watch" in Turkish) reads your nginx, SSH and firewall logs every three minutes. A rule engine
catches SSH brute force, SQL injection, webshell probes, path traversal, attack tools and hits on trap URLs, and bans
the IP in nginx, and optionally at Cloudflare's edge. An AI layer reviews the same logs for anything the rules miss.
Alerts arrive in Telegram: you approve or undo bans with a button, and can simply ask the bot what happened.

It works alongside fail2ban, not instead of it.

> Formerly `soc-ai-telegram-bot`. Upgrading from 1.x keeps your config, database and bans; see [Upgrading from 1.x](#upgrading-from-1x).

## Contents

- [Features](#features) · [Requirements](#requirements) · [Install](#install) · [Commands](#commands)
- [Rules](#rules) · [Configuration](#configuration) · [Behind Cloudflare](#behind-cloudflare) · [Updates](#updates)
- [Security model](#security-model) · [Development](#development) · [Disclaimer](#disclaimer)

## Features

- **Rule engine, per IP.** Every detection knows its source IP, and only the rule engine can ban.
- **Trap URLs.** Paths no real visitor asks for (`/.env`, `/.git/config` …) ban at once. They are compared the way
  nginx resolves them, so `//.env` or `/a/../.env` cannot slip past.
- **Approval flow.** Detections that could be false alarms (XSS, sensitive-file probes, request floods) arrive with
  *Approve / Reject* buttons. A button carries a fixed action, never a shell command.
- **Telegram control.** `/status`, `/log`, `/banlist` with per-IP *Unban* buttons, `/ban` with flexible durations
  (`30m`, `6h`, `7d`, `2w`, `permanent`, or Turkish `30dk`, `6s`, `7g`, `2hf`, `kalici`), *Undo* on every ban,
  messages in English or Turkish.
- **Plain-language chat.** Any message that is not a command goes to the AI, which answers from a read-only snapshot
  of the server: *"what happened in the last hour?"*, *"why did you ban 45.33.1.2?"*
- **Your choice of AI.** Groq, a local [Ollama](https://ollama.com) model (nothing leaves the server) or any
  OpenAI-compatible endpoint over HTTPS. IPs, e-mail addresses, passwords, tokens, session cookies and auth headers
  are masked before logs are sent anywhere.
- **`/audit`.** A read-only hardening check with a fix for every finding: SSH password and root login, UFW, open TCP
  and UDP ports, certificate expiry, pending security updates, `server_tokens`, the nginx ban include, and the
  owner and mode of the config file.
- **Daily report** at 23:55 and **automatic unban** when a ban's time is up.
- **Pinned, reversible updates.** `/update` moves only between release tags, shows the changes, installs exactly the
  commit you approved and rolls back by itself if the install fails.
- **Resilient outbound calls.** Telegram, AI and Cloudflare requests go through
  [nopanic](https://github.com/dagdelenemre/nopanic): retries with backoff that honour `Retry-After`, Telegram
  pacing, a circuit breaker during outages and one time budget for the AI model chain. Alerts Telegram did not
  accept are queued and sent on the next run. nopanic is the only dependency, pinned by hash.

## Requirements

- Ubuntu 22.04+ or Debian 12+ (systemd, journald), Python 3.10+ with `venv` (the installer adds `python3-venv` if needed)
- nginx, ideally UFW
- A Telegram bot from [@BotFather](https://t.me/BotFather) and your chat ID
- Optional: a [Groq](https://console.groq.com) API key, a local Ollama, or another OpenAI-compatible endpoint

## Install

```bash
git clone https://github.com/efefdev/nobetci.git
cd nobetci
sudo python3 install.py
```

The installer puts the code in `/opt/nobetci/app`, its one dependency in `/opt/nobetci/venv` (hash-checked) and the
`nobetci` command in `/usr/local/bin`. It creates `/etc/nobetci/config.env` (root only, `0600`) and enables the bot
and its timers. Then:

1. Fill in `/etc/nobetci/config.env`: at least `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` and `SERVER_IP`.
2. **Include the ban list in nginx**, inside every `server { }` block you want protected:
   ```nginx
   include /etc/nginx/snippets/blocked-ips.conf;
   ```
   Without this line bans are written but have no effect; `nobetci check` and `/status` warn you.
3. Optional snippets in [`config_templates/`](config_templates): `block-sensitives.conf` drops common probes, and
   `cloudflare-real-ip.conf` restores visitor IPs behind Cloudflare (see [Behind Cloudflare](#behind-cloudflare)).
4. Run `sudo nobetci check`, then `sudo systemctl restart nobetci-bot` and send `/help` to your bot.

Running the installer again is safe: an existing config is never overwritten, only new settings are appended.

## Commands

| Telegram | CLI | |
|---|---|---|
| `/status` | | disk, memory, load, services, nginx include check |
| `/log [hours]` | | nginx, SSH and UFW summary (up to 24 h) |
| `/banlist` | | active bans with time left and *Unban* buttons |
| `/ban <ip> [duration] [reason]` | `nobetci ban <ip> [duration] [reason]` | default 7 days; a longer ban extends an existing one |
| `/unban <ip>` | `nobetci unban <ip>` | |
| `/threats`, `/stats` | | today / last 7 days |
| `/analyze` | `nobetci analyze` | run an analysis now |
| `/audit` | `nobetci audit` | hardening audit |
| `/update` | `nobetci update` | check for a release, approve or roll back |
| | `nobetci check` | validate config, AI, nginx include, real IP and file permissions |
| | `nobetci cloudflare-ips` | refresh the Cloudflare real-IP list once |

Timers: `nobetci analyze` every 3 minutes, `nobetci expire` every 30 minutes, `nobetci report` at 23:55, and
`nobetci cloudflare-ips` weekly if you enable it. Change a schedule with `systemctl edit nobetci-analyze.timer`.

## Rules

| Rule | Threshold | Action |
|---|---|---|
| SSH brute force | 5 failed passwords | ban 7 days |
| SSH invalid user | 3 attempts | ban 1 day |
| SQL injection | 1 request | ban 7 days |
| Webshell probe | 1 request | ban 90 days |
| Path traversal | 1 request | ban 7 days |
| Trap URL (`TRAP_PATHS`) | 1 request | ban 30 days (`TRAP_BAN`) |
| Attack tool (user agent) | 1 request | ban 1 day |
| XSS attempt | 1 request | ask, 1 day |
| Sensitive file probe | 3 requests | ask, 7 days |
| Request flood | 300 requests | ask, 1 day |
| Port scan (UFW) | 50 packets | log only |

Thresholds count per IP within one run. The attack tool rule only looks at the user agent, so its ban is short:
one hit may be a whole NAT. All rules live in [`nobetci/rules.py`](nobetci/rules.py).

## Configuration

Everything is in `/etc/nobetci/config.env`; see [`config_templates/config.env.example`](config_templates/config.env.example).
The most useful settings:

- `WHITELIST`: comma-separated IPs or CIDRs that are never banned (your home or office). `SERVER_IP`, Cloudflare's
  ranges and private networks are always protected. `nobetci check` reports entries it cannot parse.
- `TELEGRAM_ADMIN_IDS`: in a group chat, the user IDs allowed to ban, unban, update and press approval buttons.
  Without it, only the owner of a private chat can.
- `AI_PROVIDER`: `groq`, `ollama` or `openai`; `AI_BASE_URL` for any other OpenAI-compatible endpoint (HTTPS, or
  plain HTTP to this machine only). `AI_MODELS` is the fallback chain. Leave the key empty to run rules only;
  `AI_CHAT="off"` turns off the chat.
- `TRAP_PATHS` / `TRAP_BAN`: never list a path your site really serves. Not WordPress? Add `/wp-login.php,/xmlrpc.php`.
- `CF_API_TOKEN` + `CF_ZONE_ID` (or `CF_ACCOUNT_ID`): also block at Cloudflare's edge. The token needs
  *Zone › Firewall Services › Edit*. If removing an edge rule fails, it is retried on the next expiry run.
- `LANG`: `tr` or `en`.

## Behind Cloudflare

Behind Cloudflare, every request reaches nginx from a Cloudflare address unless nginx restores the visitor's IP.
Cloudflare addresses are never banned, so without real IP the web rules cannot act. nobetci notices this and warns
you in Telegram and in `nobetci check`. To fix it:

```bash
sudo systemctl enable --now nobetci-cloudflare-ips.timer
```

The timer keeps `/etc/nginx/conf.d/cloudflare-real-ip.conf` in sync with Cloudflare's published ranges. The list is
checked before it is written: no `/0`, no private or reserved ranges, a plausible count, and a close match with the
known ranges.

## Updates

`/update` fetches release tags, shows what changed since your version and offers *Update* and, after an update,
*Roll back*. The approval is bound to the commit the tag pointed to when you saw the changes: if the tag has moved by
the time it is applied, nothing is installed. If the install fails, the previous commit is restored and reinstalled,
and the result is reported in Telegram.

## Security model

- The bot answers only `TELEGRAM_CHAT_ID`. Strangers get no reply; you get an hourly summary of who tried.
  Commands and buttons that change the server are accepted only from the private chat's owner, or in a group from
  `TELEGRAM_ADMIN_IDS`.
- Telegram can trigger a fixed set of actions (ban, unban, update, roll back), never a shell command.
- Logs are attacker-controlled. They are masked before leaving the server, and any `<` `>` in them is replaced so
  they cannot forge prompt sections. In chat, attacker-writable data sits in a separate *untrusted* section.
- The AI cannot cause a ban. Its alerts are labelled as unverified opinions, at most three per run, and any line it
  writes that contains a command or a link is not shown.
- The ban list is changed under a lock shared by the bot, the timers and the CLI. nginx is tested and reloaded after
  every change; if either fails, the previous file comes back. A ban the database could not record is undone.
- The config file and database are root-only; `nobetci check` and `/audit` verify the config file's owner and mode.
  The services run as root, because they edit nginx config and reload nginx, inside a systemd sandbox (no new
  privileges, private `/tmp`, read-only `/home`, protected kernel settings, a memory limit).
- Updates follow release tags, never `main`, are pinned to the approved commit and roll back on failure.

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Upgrading from 1.x

Run `git pull && sudo python3 install.py` in your old clone once. The installer copies `/etc/soc/config.env` to
`/etc/nobetci/config.env` (your `GROQ_API_KEY` keeps working), keeps using `/var/lib/soc/soc_logs.db` and the same
nginx ban file, removes the old `soc-*` scripts and the `soc-bot-listener` service, and enables the new timers.
From then on use `/update`.

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes --no-deps -r requirements.txt
.venv/bin/python -m unittest discover -s tests -t .
```

The tests need no network, tokens, nginx or root. Network failures (timeouts, 429, 5xx, outages) are simulated with a
fake `urlopen` and `nopanic.testing.instant()`. CI runs the tests on Python 3.10, 3.12 and 3.13, plus ruff and
gitleaks; every GitHub Action is pinned to a commit and Dependabot proposes updates.

Raise a dependency only by editing `requirements.txt` with the new version's hashes from PyPI, after reading the
release. The website lives in [`site/`](site) and is published to [nobetci.efef.dev](https://nobetci.efef.dev).

## Credits

Thanks to [Emre Kadir Dağdelen](https://github.com/dagdelenemre) for finding the 1.x import bug that silenced all
alerts, and for the resilience design and failure-scenario tests behind `nobetci/net.py`.

## Disclaimer

nobetci helps; it does not guarantee security. Try it on a staging server first, keep backups, and keep SSH access
that does not depend on the web server. You use it at your own risk.

Contact: [efealtintas.com](https://efealtintas.com) · [hi@efealtintas.com](mailto:hi@efealtintas.com) · License: MIT

---

## Türkçe

**nobetci**, nginx çalıştıran Linux sunucular için kendi sunucunda çalışan ve Telegram'dan yönetilen bir nöbetçi.

Üç dakikada bir nginx, SSH ve güvenlik duvarı loglarını okur. Kural motoru SSH kaba kuvvet denemelerini, SQL
enjeksiyonunu, webshell aramalarını, dizin aşmayı, saldırı araçlarını ve tuzak adreslere gelen istekleri yakalar;
IP'yi nginx'te, istersen Cloudflare'in kenarında da banlar. Yapay zekâ katmanı kuralların kaçırdıklarına bakar.
Uyarılar Telegram'a gelir: banı düğmeyle onaylar ya da geri alırsın, bota ne olduğunu düz Türkçe sorabilirsin.
fail2ban'in yerine değil, yanında çalışır.

**Öne çıkanlar:** IP bazlı kural motoru · nginx'in gördüğü biçimle karşılaştırılan tuzak adresler · Onayla/Reddet
düğmeleri (düğmeler komut değil sabit eylem taşır) · `/banlist`'te IP başına *Kaldır*, her banda *Geri al* · esnek
süreler (`30dk`, `6s`, `7g`, `2hf`, `kalici`) · komut dışındaki mesajlara yapay zekânın salt okunur cevabı · Groq,
yerel Ollama ya da HTTPS üzerinden OpenAI uyumlu uç nokta · loglar dışarı çıkmadan maskelenir · `/audit`
sertleştirme denetimi · günlük rapor ve otomatik ban kaldırma · onaylanan commit'e bağlı, başarısız olursa kendini
geri alan güncelleme · grupta yalnızca `TELEGRAM_ADMIN_IDS` yetkili.

### Kurulum

```bash
git clone https://github.com/efefdev/nobetci.git
cd nobetci
sudo python3 install.py
```

1. `/etc/nobetci/config.env` dosyasını doldur: en az `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `SERVER_IP`.
2. **Ban listesini nginx'e dahil et.** Korumak istediğin her `server { }` bloğuna ekle:
   `include /etc/nginx/snippets/blocked-ips.conf;` Bu satır yoksa banlar dosyaya yazılır ama işe yaramaz;
   `nobetci check` ve `/status` seni uyarır.
3. Cloudflare arkasındaysan gerçek ziyaretçi IP'si için: `sudo systemctl enable --now nobetci-cloudflare-ips.timer`
4. `sudo nobetci check`, ardından bota `/help` yaz.

Kurulumu tekrar çalıştırmak güvenli: mevcut config'in üzerine yazılmaz, yalnızca yeni ayarlar eklenir.

**1.x'ten geçiş:** eski klonunda bir kez `git pull && sudo python3 install.py` çalıştır. Config, veritabanı ve
banlar korunur, eski `soc-*` betikleri ve servis kaldırılır. Sonrasında güncellemeler için `/update` kullan.

### Sorumluluk reddi

nobetci güvenliğe yardım eder, garanti vermez. Önce test sunucusunda dene, yedek al, web sunucusuna bağlı olmayan
bir SSH erişimin olsun. Kullanım sorumluluğu sana aittir.
