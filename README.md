# Linux Server Dashboard

A self-hosted homelab dashboard for a single Linux server. FastAPI backend,
a single-page dark-themed frontend (Tailwind + Chart.js), live system
metrics pulled straight from `/proc`, and control panels for a handful of
common homelab services.

![status](https://img.shields.io/badge/status-homelab--use--only-orange)

> **⚠️ Before you deploy this: read [Security](#security) first.**
> The dashboard is protected by a sign-in page with a session cookie (a local admin login, plus
> optional Jellyfin accounts with two roles: admin and read-only) —
> it is **not** a fine-grained permissions system, and the password and cookie
> travel unencrypted unless you're on HTTPS or a private network.
> This is written for a box that's only reachable over your LAN or a VPN
> like Tailscale — **do not expose it directly to the internet.**

---

## Table of contents

- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Installing the services](#installing-the-services)
- [Configuration reference](#configuration-reference)
- [Running as a systemd service](#running-as-a-systemd-service)
- [Components](#components)
- [Security](#security)
- [Troubleshooting](#troubleshooting)
- [License](#license)

---

## What it does

The dashboard is two pages. The main page (`/`) has a health banner (it appears
only when Sonarr, Radarr, Prowlarr or Seerr report a problem) and three columns of
system widgets. Everything media-related lives on its own **Media** page (`/media`),
linked from the header.

- **Left (system)** — hardware power controls, OS package updates, and system
  hardware: per-core CPU + RAM +
  per-drive usage (used/free/total, whole-disk size, SMART
  health/temperature/life remaining, an Unmount button for non-system drives,
  and a Mount All button that mounts anything in `/etc/fstab` that isn't
  mounted yet).
- **Center** — CPU/RAM history chart, network + disk I/O history chart, a
  process monitor that flags processes hogging CPU or stuck in an
  uninterruptible (`D`) state, and a live list of monitored systemd services.
- **Right (network)** — Pi-hole stats/controls, Pi-hole's own update checker,
  public IP (with an on-demand speed test), WireGuard + Tailscale tunnel status.
- **Media page** (`/media`, three columns) — active Jellyfin streams
  with playback controls, a virtual remote for a Google TV / Android TV, Open
  on TV; Add Media (search and add a show to Sonarr or a movie to Radarr),
  Seerr's media requests with approve / decline, and Sonarr's upcoming episodes;
  qBittorrent transfer stats and the Sonarr + Radarr download queue with live
  qBittorrent progress; and the media integrity checker, which scans the media library for
  blank, truncated or corrupt video files on demand. The **Media** button in
  the main page's header opens it, and **Dashboard** on the Media page goes back.
  The health banner is shown on both pages.

On a phone the columns on each page dissolve into one list, with the
most-used widgets first. Every widget can be minimized.

Everything refreshes itself every 2–10 seconds depending on the widget — no
manual refresh needed.

## Architecture

```
main.py       FastAPI backend. Serves index.html, media.html and a set of JSON/websocket
              endpoints. Background asyncio tasks poll /proc, systemd, and
              a few third-party APIs on a loop and cache the results, so
              frontend polling is always answered from cache (fast, and
              doesn't hammer /proc or external services every request).

index.html    Main page: system, network and Pi-hole widgets. Single-file
              frontend. Tailwind CSS via CDN, Chart.js for the two history
              charts, vanilla JS (no build step) for polling and DOM updates.

media.html    Media page (served at /media): Jellyfin, TV remote, Sonarr /
              Radarr / Seerr, downloads and the media integrity checker.
              Also a single file, same stack and styling as index.html.
```

Most system metrics (CPU%, RAM%, disk I/O, network throughput) are read
directly from `/proc` — no `psutil` dependency. Three integrations
(Jellyfin, Pi-hole, qBittorrent) talk to those services' own HTTP APIs
using credentials from `.env`.

## Prerequisites

- A Linux host (this reads `/proc`, and shells out to `systemctl`,
  `smartctl`, `wg`, `apt-get`, `kill`, `shutdown`, `mount`, `umount` — it will not run on
  macOS or Windows as-is)
- Python 3.9+
- `sudo` access for the user running the app (see
  [systemd/dashboard-sudoers.example](systemd/dashboard-sudoers.example))
- Optional, only if you want the relevant widget to populate:
  - A Jellyfin server with an API key
  - Pi-hole v6+ (uses the newer session-based API)
  - qBittorrent with the WebUI enabled
  - `smartmontools` installed (`smartctl`) for drive health
  - `ffprobe`/`ffmpeg` for the Media Integrity widget's *probe* and *full* modes
    (Jellyfin's bundled copy in `/usr/lib/jellyfin-ffmpeg` is found automatically)
  - WireGuard (`wg-quick@<tunnel>.service`) and/or Tailscale running
  - One or more Google TVs / Android TVs, on the same LAN or reachable over Tailscale, for the
    TV Remote widget (add and pair them from the widget, see [Components](#components))
  - The `windscribe-switch` script at `/usr/local/bin/windscribe-switch`,
    with Windscribe WireGuard `.conf` files (or legacy `<name>.env` files)
    in `/etc/wireguard/locations/` — the script is included in this repo as
    `windscribe-switch`, see [Components](#components)

## Installation

```bash
# 1. Clone
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>

# 2. Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure
cp .env.example .env
nano .env                          # set DASHBOARD_USERNAME/PASSWORD + your real URLs/credentials
                                    # the app refuses all requests until the dashboard
                                    # username/password are set — see Security below

# 5. Set up sudo access for the commands the app needs
sudo cp systemd/dashboard-sudoers.example /etc/sudoers.d/dashboard
sudo nano /etc/sudoers.d/dashboard # replace <YOUR_USERNAME> with your actual user
sudo chmod 440 /etc/sudoers.d/dashboard
sudo visudo -c                     # validates syntax — fix anything it flags

# 6. Install the Windscribe location switcher (skip if you don't use Windscribe)
sudo install -m 755 -o root -g root windscribe-switch /usr/local/bin/windscribe-switch
sudo install -m 755 -o root -g root tools/windscribe_fetch.py /usr/local/bin/windscribe-fetch
                                    # (Windscribe location tool — see Components)
                                    # then drop Windscribe .conf files into
                                    # /etc/wireguard/locations/ (chmod 600)

# 7. Run it
uvicorn main:app --host 0.0.0.0 --port 8000
```

Visit `http://<server-ip>:8000` — you should see the dashboard. Widgets for
services you haven't configured yet will just show "Offline" or `--`
rather than erroring.

For anything beyond a quick test, see
[Running as a systemd service](#running-as-a-systemd-service) below so it
survives reboots and terminal closes.

## Installing the services

The dashboard only talks to these services; it doesn't install them. Each one is optional:
leave its settings out of `.env` and its widget just says it isn't configured. The links go to
each project's own install guide (the right place for current, distro-specific steps); the notes
say how this dashboard was set up on Debian, natively (no Docker), and what to put in `.env`.

| Service | Install guide | Notes for this dashboard |
|---------|---------------|--------------------------|
| Jellyfin | [jellyfin.org/docs → Linux](https://jellyfin.org/docs/general/installation/linux) | Debian/Ubuntu: the official APT repository (or `sudo apt install extrepo && sudo extrepo enable jellyfin`, then `sudo apt install jellyfin`). Web UI on port 8096. Create an API key under *Dashboard → API Keys* → `JELLYFIN_URL`, `JELLYFIN_API_KEY`. |
| Pi-hole (v6+) | [docs.pi-hole.net → Installation](https://docs.pi-hole.net/main/basic-install/) | Official installer: `curl -sSL https://install.pi-hole.net \| bash` (or download `basic-install.sh` and read it first). Then follow its post-install steps to point your router / Tailscale DNS at it. Needs v6 (session API) → `PIHOLE_URL`, `PIHOLE_PASSWORD`. |
| Sonarr | [Servarr wiki → Sonarr on Linux](https://wiki.servarr.com/sonarr/installation/linux) | Official install script from [sonarr.tv](https://sonarr.tv/#downloads-linux) sets up a systemd service. Port 8989; API key under *Settings → General* → `SONARR_URL`, `SONARR_API_KEY`. |
| Radarr | [Servarr wiki → Radarr on Linux](https://wiki.servarr.com/radarr/installation/linux) | The community [Servarr install script](https://wiki.servarr.com/install-script) handles it (pick Radarr). Port 7878 → `RADARR_URL`, `RADARR_API_KEY`. |
| Prowlarr | [Servarr wiki → Prowlarr on Linux](https://wiki.servarr.com/prowlarr/installation/linux) | Same Servarr install script (pick Prowlarr). Port 9696. Only used for the health banner → `PROWLARR_URL`, `PROWLARR_API_KEY`. |
| Seerr | [docs.seerr.dev → Getting Started](https://docs.seerr.dev/getting-started/) | Docker is the project's recommended route; this setup builds from source (the *Build From Source* page there) in `/opt/seerr/app` as user `seerr` with a systemd unit. If `next build` stops at an upgrade prompt, run `CI=true pnpm build:next 2>&1 \| cat`. Port 5055; API key under *Settings → General* → `SEERR_URL`, `SEERR_API_KEY`. |
| qBittorrent | [qBittorrent wiki → running without a desktop (WebUI + systemd)](https://github.com/qbittorrent/qBittorrent/wiki/Running-qBittorrent-without-X-server-(WebUI-only,-systemd-service-set-up,-Ubuntu-15.04-or-newer)) | `sudo apt install qbittorrent-nox`, run it as a systemd service, set a WebUI password → `QBITTORRENT_URL`, `QBITTORRENT_USERNAME`, `QBITTORRENT_PASSWORD`. |
| WireGuard | [wireguard.com/install](https://www.wireguard.com/install/) | `sudo apt install wireguard`. Windscribe configs come from Windscribe's [WireGuard config generator](https://windscribe.com/getconfig/wireguard); drop the downloaded `.conf` files in `/etc/wireguard/locations/` and install `windscribe-switch` (step 6 above). |
| Tailscale | [tailscale.com → Install on Linux](https://tailscale.com/kb/1031/install-linux) | `curl -fsSL https://tailscale.com/install.sh \| sh`, then `sudo tailscale up`. Set `TAILSCALE_IP` so widget links work away from home. If a WireGuard VPN takes the default route, keep tailnet traffic on Tailscale with `sudo ip rule add to 100.64.0.0/10 lookup 52 priority 5` (table 52 is Tailscale's). |
| ADB (optional) | [Android developers → adb](https://developer.android.com/tools/adb) | Not needed: the TV Remote opens apps over the remote protocol. Only a fallback: `sudo apt install adb`, enable network debugging on the TV, `adb connect <tv-ip>:5555` once and accept the prompt. |
| smartmontools, ffmpeg | Debian packages | `sudo apt install smartmontools` for drive health; `ffprobe` comes with Jellyfin (`jellyfin-ffmpeg`) or `sudo apt install ffmpeg`. |

Check the exact `.env` names against the [Configuration reference](#configuration-reference) and
`.env.example`.

## Configuration reference

All configuration lives in `.env` (copy from `.env.example` — never commit
the real `.env`, it's already covered by `.gitignore`).

| Variable | Default | Required for |
|---|---|---|
| `DASHBOARD_NAME` | `Server` | Optional — the name in the page title and heading (`GreenPlanet` shows as "GreenPlanet Dashboard"), and the name the TV Remote shows on the TV when pairing |
| `DASHBOARD_USERNAME` | *(empty)* | Logging into the dashboard at all — see [Security](#security) |
| `DASHBOARD_PASSWORD` | *(empty)* | same. This local account is always an admin and keeps working when Jellyfin is down |
| `JELLYFIN_LOGIN` | *(off)* | Optional — `true` lets people sign in with their Jellyfin username and password, see [Security](#security) |
| `DASHBOARD_ALLOWED_USERS` | *(empty)* | Optional — comma-separated Jellyfin usernames allowed in as read-only users (`*` = every Jellyfin user). Jellyfin admins don't need listing |
| `JELLYFIN_URL` | `http://192.168.1.10:8096` | Active Streams widget, subtitle toggle |
| `JELLYFIN_API_KEY` | *(empty)* | same — generate one in Jellyfin under Dashboard → API Keys |
| `PIHOLE_URL` | `http://192.168.1.10/api` | Network Protection + Pi-hole Updates widgets |
| `PIHOLE_PASSWORD` | *(empty)* | same — your Pi-hole admin password |
| `QBITTORRENT_URL` | `http://192.168.1.10:8080` | BitTorrent Engine widget |
| `QBITTORRENT_USERNAME` | `admin` | same |
| `QBITTORRENT_PASSWORD` | *(empty)* | same — enable the WebUI in qBittorrent's settings first |
| `SONARR_URL` | `http://192.168.1.10:8989` | Add Media (Shows), Download Queue and Upcoming Episodes (optional — without a key they just say Sonarr isn't configured) |
| `SONARR_API_KEY` | *(empty)* | same — Sonarr → Settings → General → API Key |
| `RADARR_URL` | `http://192.168.1.10:7878` | Add Media (Movies) and Download Queue (optional — without a key Radarr is skipped) |
| `RADARR_API_KEY` | *(empty)* | same — Radarr → Settings → General → API Key |
| `SEERR_URL` | `http://192.168.1.10:5055` | Media Requests widget (optional) |
| `SEERR_API_KEY` | *(empty)* | same — Seerr → Settings → General → API Key (an admin key, so it can approve and decline) |
| `ADMIN_PATH` | `admin` | the path of the private ideas board (`/<ADMIN_PATH>`). It isn't linked from any page; pick something less guessable. Letters, digits, `-` and `_` only |
| `ADMIN_IDEAS_FILE` | `~/.config/dashboard-admin/ideas.json` | where the ideas board saves its state |
| `PROWLARR_URL` | `http://192.168.1.10:9696` | Health banner (optional) |
| `PROWLARR_API_KEY` | *(empty)* | same — Prowlarr → Settings → General → API Key |
| `MEDIA_LIBRARY` | `/mnt/Media` | Media Integrity widget — folder to scan |
| `MEDIA_REPORT` | `~/bad_media_files.txt` | same — where the report is written (must be outside the library) |
| `MEDIA_CHECK_SCRIPT` | `check_media_headers.sh` next to `main.py` | same |
| `TV_IP` | *(empty)* | TV Remote widget — optional. Only used once, to create the first TV when no saved TV list exists yet; after that TVs are managed in the widget |
| `TV_CERT_DIR` | `~/.config/dashboard-tv` | same — where the pairing certificate and the saved TV list (`tvs.json`) are stored (outside the repo) |
| `TV_ADB` | `1` | TV Remote — optional ADB fallback for app buttons and Open on TV (used only if `adb` is installed); set `0` to never use it |
| `TV_ADB_PORT` | `5555` | same — the TV's network-debugging port |
| `TV_JELLYFIN_CLIENT` | `Wholphin` | Open on TV — matched (case-insensitively) against the client/device name of the TV's Jellyfin session, to find which Jellyfin user the TV app is signed in as |
| `TV_JELLYFIN_USER_ID` | *(empty)* | same — set the TV app's Jellyfin user id directly instead of looking it up (needed only if several users exist and the app has never been opened) |

Missing `DASHBOARD_USERNAME`/`DASHBOARD_PASSWORD` is treated differently: the
app fails closed and returns a `500` on every request until both are set,
rather than just logging a warning — see [Security](#security).

The app also prints a `[Config Warning]` to stdout/logs on startup listing
any of `JELLYFIN_API_KEY`, `PIHOLE_PASSWORD`, `QBITTORRENT_PASSWORD` that
are still blank, so a misconfigured integration fails loud instead of
silently returning empty widgets.

A few things are currently hardcoded in `main.py` rather than pulled from
`.env` — worth editing directly if they don't match your setup:

- `SERVICES_TO_MONITOR` — the list of systemd units shown in "Core Services
  Daemon" and available to the Process Monitor's "Restart" action
  (defaults to Jellyfin, Pi-hole FTL, qBittorrent, a WireGuard tunnel named
  `windscribe`, Tailscale, Samba, and the arr stack: `sonarr`, `radarr`,
  `prowlarr` and `seerr`; units that aren't installed just show as inactive)
- The network interface used for throughput stats (defaults to `eth0`,
  falls back to auto-detecting the first non-loopback interface)
- `HIGH_CPU_THRESHOLD` / `HANG_SUSTAIN_CYCLES` and similar process-monitor
  tuning constants

## Running as a systemd service

A template unit file is at
[systemd/dashboard.service.example](systemd/dashboard.service.example).

```bash
sudo cp systemd/dashboard.service.example /etc/systemd/system/dashboard.service
sudo nano /etc/systemd/system/dashboard.service   # fill in <PLACEHOLDER> values
sudo systemctl daemon-reload
sudo systemctl enable --now dashboard
```

Two things that commonly trip people up:

- **`ExecStart` must point at the venv's `uvicorn`**, not the system
  Python — otherwise the service won't see your installed dependencies.
- **`WorkingDirectory` must be the project directory** — `.env` is loaded
  relative to the process's current working directory, so if this is
  wrong the app silently falls back to empty config.

Check it's running and pulling `.env` correctly:

```bash
sudo systemctl status dashboard
sudo journalctl -u dashboard -n 200 | grep -i "Config Warning"   # should be empty
```

## Components

| Widget | Backend source | Notes |
|---|---|---|
| System Compute Timeline / Hardware | `/proc/stat`, `/proc/meminfo`, `/sys/class/thermal` | Per-core CPU computed from tick deltas between polls |
| I/O Throughput | `/proc/net/dev` equivalent via interface stats, `/proc/diskstats` | |
| Disk usage / SMART health | `/proc/mounts` + `statvfs`, `/sys/block` for whole-disk size, `smartctl -j` | Background loop polls every 30s so `smartctl` (slow, needs sudo) isn't run per-request. SATA, USB-bridged and NVMe drives are supported; drives that are spun down are skipped (last known values kept) so polling doesn't wake them — see `SMART_SKIP_STANDBY` in `main.py`. A drive that reports no SMART data shows `N/A`, never a false `OK`. |
| Drive Unmount | `POST /api/control/unmount` → `sudo umount` | Plain (never forced) unmount, only for mount points currently in `/proc/mounts`. System mounts (`/`, `/boot/firmware`, `/home`, …) are refused server-side. Fails with "target is busy" if a service still has files open on the drive. To bring drives back, use **Mount All** (below). |
| Drive Mount All | `POST /api/control/mount-all` → `sudo mount -a` | Mounts every `/etc/fstab` entry that isn't mounted yet (skips `noauto`), so unmounted drives reappear as cards. The widget lists which fstab drives are currently unmounted (and flags ones that aren't plugged in), and highlights the button when there's something it can mount. Safe to click with everything already mounted. Only mounts what's already in fstab — the dashboard can't mount arbitrary devices. |
| Process Monitor | `/proc/[pid]/stat`, `/status`, `/cmdline` | Flags sustained ≥80% CPU or `D`-state processes; can terminate/kill any listed PID, or `systemctl restart` if it maps to a monitored service |
| Core Services Daemon | `systemctl is-active` | Start/stop/restart any service in `SERVICES_TO_MONITOR`. Sonarr, Radarr, Prowlarr, Seerr, Jellyfin, Pi-hole and qBittorrent rows carry an open-in-new-tab link (Tailscale IP from `TAILSCALE_IP` plus the port from the service's `*_URL`) |
| Hardware Controls | `shutdown` | Reboot / shutdown the host |
| Package Manager | `apt-get -s upgrade` / `apt-get upgrade -y` | Debian/Ubuntu-specific |
| Network Protection (Pi-hole) | Pi-hole v6 API (`/api/dns/blocking`, `/api/stats/...`) | Enable/disable blocking, timed disable, top blocked domains |
| Pi-hole Updates | `pihole -v` (parsed) + `pihole -up` | |
| Active Streams (Jellyfin) | Jellyfin `/Sessions` API | Play/pause, stop, toggle English subtitles. Poster art is proxied through the dashboard (`/api/jellyfin/poster/<id>`, using `JELLYFIN_URL`), so your browser only needs to reach the dashboard, not Jellyfin directly. |
| Tunnel Routing Topology | `wg show <tunnel> dump`, `tailscale status --json` | |
| Windscribe Location Switcher | `windscribe-switch` — a bash script included in this repo, installed to `/usr/local/bin/windscribe-switch` | Switches between pre-configured Windscribe WireGuard locations, with handshake verification and automatic revert if the new location fails to connect. This app only shells out to it — to add a location, drop the `.conf` file you download from Windscribe into `/etc/wireguard/locations/` — no reformatting. The name shown in the dropdown comes from the filename (`Windscribe-Boston-Harvard-WG.conf` → `Boston-Harvard`). Legacy `<name>.env` files still work. See the script's own header comment for details. It waits up to 15 s for the handshake (the first connection to a server your key hasn't used before can be slow). |
| Windscribe Location Tool | `tools/windscribe_fetch.py` — a Python script (standard library only) included in this repo, installed to `/usr/local/bin/windscribe-fetch` | Makes and refreshes the `.conf` files in `/etc/wireguard/locations/`, so you don't have to download one per location. **Add locations:** download one WireGuard config from Windscribe's generator, then `sudo windscribe-fetch --source <that.conf> --list` shows every location, and `sudo windscribe-fetch --source <that.conf> toronto london` writes one file per match (`--all` writes every location; existing files are kept unless you add `--force`). Your private key, address and preshared key are copied from the source config; each location's server key and hostname come from Windscribe's public server list, so no login or cookie is needed. **Refresh:** `sudo windscribe-fetch --refresh` updates the server key and endpoint in the files you already have (a `.bak` is kept for each file it changes; files not in the list are left alone). Locations that don't allow P2P are listed in `/etc/wireguard/locations/no-p2p.txt` (rewritten by both modes), and the dropdown shows them as *(no P2P)* (switching to one while qBittorrent has active torrents adds a warning to the confirm dialog); `--list` marks them too. Windscribe's server list only flags P2P per region, so the tool also uses the no-P2P countries and cities Windscribe publishes on its [P2P help page](https://windscribe.com/knowledge-base/articles/does-windscribe-allow-peer-to-peer-p2p-traffic) (copied into `NO_P2P_COUNTRIES` / `NO_P2P_CITIES` at the top of the script, so edit them there if that page changes). Run `--refresh` once after installing to fill the file in for locations you already have. The **Update locations** link in the Windscribe widget opens a panel with *Refresh saved locations* (`--refresh`, `POST /api/windscribe/refresh`) and a search box for locations you don't have yet (`GET /api/windscribe/search`, `POST /api/windscribe/add`, which run `windscribe-fetch --search` / `--add` and take your keys from one of your saved `.conf` files). Searching is read-only; refreshing and adding are admin-only. All three need their own sudoers lines — see `systemd/dashboard-sudoers.example` (the search/add lines are wildcards, so `windscribe-fetch` refuses any argument starting with `-` in those modes). |
| Media Integrity | `check_media_headers.sh` (in this repo) via `POST /api/media/check`, `POST /api/media/cancel`, `GET /api/media/status` | Read-only scan for blank, truncated or corrupt video files. Three modes: *header* (first bytes only, fast), *probe* (`ffprobe` reads every packet — reads the whole drive) and *full* (`ffmpeg` decodes everything — very slow on a Pi). Runs as one background job at a time, at low CPU/disk priority, with a progress bar and a Cancel button. Results come from the script's report file and survive a dashboard restart; **Re-check listed** re-tests only the files from the last report. Refuses to run when the library isn't mounted, so an unmounted drive can't produce a false "clean". It never modifies, moves or deletes media. |
| BitTorrent Engine | qBittorrent WebUI API (`/api/v2/...`) | Session-cookie auth, cached and re-authenticated on expiry |
| Add Media | Sonarr API (`GET /api/sonarr/lookup`, `/options`, `/poster`, `POST /api/sonarr/add`) and Radarr API (`GET /api/radarr/lookup`, `/options`, `/poster`, `POST /api/radarr/add`) | A **Shows / Movies** switch at the top. Search by name (or `tvdb:<id>` / `imdb:<id>` for shows, `tmdb:<id>` / `imdb:<id>` for movies) and press **Add**. The root folder and quality profile are the app's own (each app's choices, the monitor option and *Search right away* are remembered in the browser). The dashboard looks the title up again by id on the server and sends the app its own lookup object with your choices filled in, and it refuses a root folder or quality profile the app doesn't list. Titles already in the library show *In Sonarr* / *In Radarr* instead of a button. Movies are added with minimum availability *Released*, so nothing in cinemas gets grabbed as a cam copy. Posters come through the dashboard, so the browser needs no route to either app and the API keys never leave the server. Tested against the Sonarr v4 API; for v3 it also sends the language profile Sonarr v3 requires. |
| Media Requests | Seerr API (`GET /api/seerr/requests`, `POST /api/seerr/request/<id>` with `{"action": "approve" \| "decline"}`, `GET /api/seerr/poster`) | Pending requests with **Approve** and **Decline** buttons (both ask for confirmation; approving makes Seerr send the request on to Radarr/Sonarr), a count line, and the eight most recently handled requests with their state (*Approved*, *Processing*, *Available*, *Declined*…). Seerr's requests carry only a TMDB id, so titles and posters are looked up once and remembered. Refreshed every 15 s, and only while the widget is open. Needs an admin API key. |
| Download Queue | Sonarr and Radarr `GET /api/v3/queue` joined to qBittorrent `torrents/info` (`GET /api/queue`) | One row per download from either app, tagged *TV* or *Movie* (a season pack's episodes are folded into one row such as `S02E01-E08`), with progress, speed, ETA, seeds/peers and state from qBittorrent. The apps' `downloadId` is the torrent hash, which is how the two are matched (one qBittorrent lookup covers both apps). Once a torrent finishes, the row shows what the app is doing with it instead (*Import pending*, *Import blocked*, …), and anything the app is warning about is outlined in amber with its message. A badge shows whether the Windscribe tunnel is up. If one app can't be reached the other's queue still shows, with a note; if qBittorrent can't be reached the rows fall back to the apps' own numbers. The apps are only polled while a browser has the page open and the widget isn't minimized (one snapshot shared for ~4 s however many tabs are open). Read-only. |
| Upcoming Episodes | Sonarr `GET /api/v3/calendar` (`GET /api/sonarr/calendar?days=7`) | Monitored episodes from yesterday through the next 7 days, grouped by day in the browser's time zone. Each shows whether it is already downloaded, or aired but not downloaded yet. Refreshed every 5 minutes (and only while the widget is open). |
| Health banner | Sonarr and Radarr `GET /api/v3/health`, Prowlarr `GET /api/v1/health`, Seerr `GET /api/v1/request/count` (`GET /api/arr/health`) | A strip above the widgets, hidden while all is well. It lists the warnings and errors from each app's own System → Status page (with its *details* link), tells you when Sonarr, Radarr, Prowlarr or Seerr can't be reached or reject the API key (Seerr has no health list of its own, so it is only checked for being up with a working key), and warns when the Windscribe tunnel is down while qBittorrent has active torrents. Plain notices (such as "an update is available") are left out. An app with no API key set is skipped without complaint. Checked every 30 s; the tunnel check uses the dashboard's own live status. |
| Open on TV | Jellyfin API (`GET /api/tv/library`, `POST /api/tv/open`) + Android TV Remote protocol | Browse the latest additions or search movies and shows, then press **Open** on a title: the dashboard sends the TV a `wholphin://play?serverId=…&userId=…&itemId=…` link over the TV Remote connection (the same "open link" request the Google TV phone app sends; no ADB needed), which opens that movie's or show's page in Wholphin (starting the app if needed). Playback is then started on the TV, or with the TV Remote widget's OK button. This deliberately stops at the title's page: Wholphin 1.1.1 advertises no remote play commands to Jellyfin (so Jellyfin's "play on device" does nothing), and its link support is experimental. The dashboard waits a few seconds for Wholphin to come to the front and reports an error if it doesn't; if ADB is installed it is tried as a fallback. It opens the title on the TV selected in the TV Remote widget, using the Jellyfin user from that TV's own Jellyfin session (matched by the TV's address, so TVs signed in as different users stay apart); a TV's user can also be pinned by setting `jellyfin_user_id` in `tvs.json` (or through `PATCH /api/tv/<id>`). Only movies, shows and episodes can be opened; the item id is checked against Jellyfin first, and every id that goes into the link is validated as hex. |
| TV Remote | Android TV Remote protocol v2 (port 6466) via `androidtvremote2` — `GET /api/tv/status`, `POST /api/tv/key`, `POST /api/tv/app`, plus `POST /api/tv/discover`, `POST /api/tv`, `PATCH`/`DELETE /api/tv/<id>` and `POST /api/tv/<id>/pair/start` and `/pair/finish` to manage TVs | D-pad, back/home/menu/power, volume, media keys and an app launcher, for **any number of TVs**. A dropdown at the top picks the TV (the choice is remembered in the browser and shared with Open on TV). The search button runs **Find TVs**: it looks on this machine's LAN(s) and over Tailscale (online peers plus the subnets they advertise; `pip install zeroconf` adds mDNS discovery), and each result has an **Add** button, or add one by IP. A TV that isn't paired shows a pairing panel: press *Start pairing*, type the code the TV displays, done. The TV list is saved in `~/.config/dashboard-tv/tvs.json` (one pairing certificate serves every TV); the pencil renames a TV and the bin removes it. Each TV keeps one long-lived connection that reconnects by itself. `python tools/find_tvs.py` runs the same search from a terminal (it also shows which TVs are paired and have ADB open), and `python tools/tv_remote_test.py pair --host <ip>` still pairs from a terminal. The launcher buttons (Wholphin, YouTube TV, Apple TV by default) show a logo when you put one in `static/tv-icons/<app id>.svg` (or `.png`/`.webp`/`.jpg`); see the README there. Only key names in `TV_KEYS` and apps in `TV_APPS` (both in `main.py`) are accepted, so the API can't forward arbitrary commands to the TV. The widget shows the foreground app's package name, which is the easiest way to find the right ID for `TV_APPS`. **App launching emulates the phone remote:** each app in `TV_APPS` has a `link` the app registers on the TV (`wholphin://view`, `https://tv.youtube.com`, `https://tv.apple.com`), sent over the same paired connection as the D-pad, and the dashboard confirms the launch by watching the foreground app become that app's package (it reports an error, including which app opened instead, if not). ADB is not needed. If `adb` is installed and authorized it is used as a fallback when the link doesn't bring the right app up; set `TV_ADB=0` to turn that off. Package-only links (`market://launch?id=…`) are deliberately not used: many TVs, including TCL, reject them. |

## Security

**The dashboard requires a login before anything loads.**
Set `DASHBOARD_USERNAME` and `DASHBOARD_PASSWORD` in `.env` (and/or turn on
`JELLYFIN_LOGIN`) — the app refuses every request (fails closed) until one
of those is set, so there's no way to accidentally run it unauthenticated. Visiting any page without being
signed in redirects to `/login`; a **Log out** button sits in each page header.

### Signing in with Jellyfin (optional)

Set `JELLYFIN_LOGIN=true` and the login page also accepts Jellyfin accounts. The
username and password are checked by Jellyfin itself (`POST /Users/AuthenticateByName`
on `JELLYFIN_URL`); the dashboard never stores them, and drops the access token Jellyfin
issues, since it only needs the yes/no. Then:

- A Jellyfin **administrator** becomes a dashboard **admin** (full control).
- Any other Jellyfin user becomes a **read-only user**, but only if they're listed in
  `DASHBOARD_ALLOWED_USERS` (or it is `*`). Everyone else — and every disabled Jellyfin
  account — is refused. Leave the list empty and only Jellyfin admins can sign in.
- A read-only user can see everything the dashboard shows but can't change anything: every
  request other than a plain read (GET) is refused with `403`, and the private
  `/<ADMIN_PATH>` ideas board is off limits. This is enforced in one place for all routes,
  so any endpoint added later is admin-only by default. Note that read-only users do see
  the data on screen, including Pi-hole's top domains, so list only people you're happy
  to share that with.
- Sessions are re-checked against Jellyfin every five minutes (`JF_RECHECK_SECS`), so
  disabling, demoting or un-listing someone takes effect without waiting for their cookie
  to expire, and promoting them applies without signing in again. If Jellyfin can't be
  reached, the last known role is kept.
- The **local admin** (`DASHBOARD_USERNAME`/`PASSWORD`) is the break-glass login: it is
  checked first, never depends on Jellyfin, and is what the `Authorization: Basic` header
  for scripts uses. Keep it set — without it nobody can sign in while Jellyfin is down,
  which is exactly when you'd want the dashboard to restart it.
- Jellyfin's password travels from the dashboard to `JELLYFIN_URL`, so keep that URL on
  this machine or a trusted network.
- Failed logins count against both the IP (5 per minute) and the username (10 per minute).

How the session works:

- On a correct login the server sets an `HttpOnly`, `SameSite=Lax` cookie
  (`dashboard_session`), marked `Secure` automatically when you're on HTTPS
  (or behind a proxy sending `X-Forwarded-Proto: https`). The login page has
  a **Keep me signed in** box: ticked, the cookie lasts `SESSION_DAYS` (default
  30); unticked, it ends when the browser closes (12 hours at most).
- The cookie is a signed, expiring token — no session database. The signing
  key is `SESSION_SECRET` from `.env`, or one generated and saved to
  `~/.config/dashboard-session-secret` (mode 0600) so sessions survive restarts.
  Changing the password, or the secret, signs everyone out. *Log out* clears
  the cookie in that browser but can't revoke a copy of it elsewhere before it
  expires — rotate the secret if you ever need that.
- Five wrong passwords from one IP lock that IP out for a minute (and ten against one
  username, from anywhere, lock that username out for a minute).
- API calls without a valid session get a plain `401` (the page then sends you
  to the login). For scripts, an `Authorization: Basic` header with the same
  username/password still works, e.g. `curl -u tim:password http://host:8000/api/...`.
  Browsers' own Basic headers are ignored (a browser that remembered the old pop-up login
  would otherwise stay signed in after *Log out*), so use `curl`/scripts for this.

A few things worth understanding about that setup:

- **The password and the cookie are sent in the clear over plain HTTP.**
  That's fine over HTTPS or a private network (Tailscale, WireGuard, your
  LAN); it's **not** fine over plain HTTP on an untrusted network. Don't put
  this behind a public IP without TLS in front of it.
- **There's intentionally no CORS policy** (see `main.py` — no
  `CORSMiddleware`). The frontend and API are served from the same origin, so
  cross-origin access isn't needed, and the `SameSite=Lax` cookie isn't sent on
  cross-site POST/PUT/DELETE requests. If you ever build a separate client that
  needs to call this API from another origin, add `CORSMiddleware` back with an
  explicit, narrow `allow_origins` — never `"*"`.
- There are only two roles. An admin (the local login, or a Jellyfin administrator) has
  full control — reboot, kill processes, package upgrades, everything — so don't hand
  that out the way you might a Jellyfin account. Read-only users can't change anything,
  but there are no per-widget permissions beyond that.

Beyond the login itself:

- Don't port-forward the dashboard or expose it to the public internet,
  even with auth in place — treat it the same as you would SSH or a router
  admin panel: LAN-only, or behind Tailscale/WireGuard.
- If you do need remote access, a reverse proxy with TLS
  (Caddy/nginx + Let's Encrypt, or Tailscale Serve/Funnel) sits well in
  front of this.

Secrets (`DASHBOARD_PASSWORD`, `JELLYFIN_API_KEY`, `PIHOLE_PASSWORD`,
`QBITTORRENT_PASSWORD`) live in `.env`, which is gitignored. If this repo
was ever committed *before* `.gitignore` was in place, those secrets are in
your git history even after adding `.gitignore` now — check with
`git log --all --full-history -- .env` and rotate/scrub if so.

Sudo access is scoped per-command in
[systemd/dashboard-sudoers.example](systemd/dashboard-sudoers.example)
rather than granting the app broad root access — still, `sudo systemctl`
and `sudo kill` are powerful primitives, so this is defense-in-depth
alongside the login, not a replacement for it.

## Troubleshooting

**Every request returns a 500 with "Dashboard authentication is not configured"**
Neither `DASHBOARD_USERNAME` + `DASHBOARD_PASSWORD` nor `JELLYFIN_LOGIN=true` is set in
`.env`. This is intentional — the app fails closed rather than running
unauthenticated. Set the local login and restart.

**"Couldn't reach Jellyfin" or "That Jellyfin account isn't allowed" on the login page**
The first means the dashboard couldn't talk to `JELLYFIN_URL` — sign in with the local
admin account and check Jellyfin. The second means the account is disabled in Jellyfin, or
isn't a Jellyfin administrator and isn't in `DASHBOARD_ALLOWED_USERS`.

**Browser keeps re-prompting for login / 401 after entering credentials**
Double-check for trailing whitespace or mismatched values between what
you're typing and what's in `.env` — comparison is exact and
case-sensitive. If you changed `DASHBOARD_PASSWORD` after already logging
in once, your browser may be resending the old cached credentials; a hard
refresh or clearing that site's saved credentials fixes it.

**A widget shows `--` or "Offline" forever**
Check `sudo journalctl -u dashboard -f` while reloading the page — most
integration failures print an exception message there (e.g. Jellyfin
auth failure, Pi-hole session errors).

**`[Config Warning] Missing environment variables` in the logs**
`.env` either isn't present in `WorkingDirectory`, or one of the required
values is still blank. Confirm the path with `pwd` from inside the
systemd unit's `WorkingDirectory`.

**Power/service/process controls return a 500 error**
Almost always a sudoers issue — the command isn't in
`/etc/sudoers.d/dashboard`, or the path in that file doesn't match the
binary's actual location (`which smartctl`, `which wg`, etc. to confirm).

**Unmount says "target is busy"**
Something still has files open on that drive (Jellyfin, qBittorrent, Samba, a shell `cd`'d into it). Stop it first, or find the culprit with `sudo lsof +f -- /mnt/<drive>`. The dashboard deliberately never force-unmounts.

**Mount All fails or only mounts some drives**
The alert shows `mount`'s own error. Check `sudo mount -a` on the server for the full picture. An NTFS drive that wasn't unmounted cleanly (power loss) can be refused as a dirty volume — run chkdsk on it from Windows, or as a last resort `sudo ntfsfix -d /dev/sdXN`. A drive that isn't plugged in is listed as "not connected" and can't be mounted until it is.

**SMART shows N/A for a drive**
USB enclosures often don't pass SMART through; try `sudo smartctl -a -d sat /dev/sdX` manually. Drives that are asleep keep their last known values rather than being woken up.

**SMART data never populates**
`smartmontools` isn't installed, or the device paths returned by
`smartctl --scan -j` don't match your actual drives — check
`sudo smartctl --scan -j` manually.

**qBittorrent/Pi-hole show "Offline" but the services are clearly running**
Double check `QBITTORRENT_URL`/`PIHOLE_URL` in `.env` match the actual
host/port, and that the WebUI (qBittorrent) or API (Pi-hole) is reachable
from wherever the dashboard process runs — not just from your browser.

**Windscribe location dropdown is empty or shows "Failed to load"**
Confirm `windscribe-switch` is actually at `/usr/local/bin/windscribe-switch`
and the sudoers entry for it is in place (`sudo -l` as the dashboard's user
should list it). Test the script directly first —
`sudo windscribe-switch list` — before assuming it's a dashboard issue.

**"Update locations" fails, or `windscribe-fetch` can't get the server list**
Run `sudo windscribe-fetch --refresh` directly to see the real message. It
needs `/usr/local/bin/windscribe-fetch` installed and the sudoers line
`<user> ALL=(root) NOPASSWD: /usr/local/bin/windscribe-fetch --refresh` (the
button runs exactly that command). The server list comes from Windscribe's
public `assets.windscribe.com`; if the format ever changes the script says so
rather than writing files.

**Switching Windscribe location times out or reports "unknown state"**
The script's own handshake wait (up to 15 s) plus a possible auto-revert can
take close to 60 seconds in the worst case. If it's consistently timing out, check
`sudo windscribe-switch status` directly on the server — the tunnel may be
stuck mid-transition and need a manual `sudo windscribe-switch down`.

**TV Remote badge says Offline, or "Not paired"**
Check the TV's address in the TV Remote widget's list and that it is reachable from the server (`nc -zv <tv-ip> 6466`). "Not paired" means this machine hasn't been paired with that TV yet: use the pairing panel in the widget (*Start pairing*, then type the code the TV shows). The pairing certificate is per-user, in `~/.config/dashboard-tv`, so pair as the same user the service runs as. A TV that is fully off or asleep shows Offline until it wakes, and Find TVs only sees TVs that are fully on. If Find TVs finds nothing on a machine with a VPN up, run `python tools/find_tvs.py --subnet <your-lan>/24` to see what it can reach.

**An app button does nothing, or opens the wrong app**
The widget says which app opened instead, or that nothing opened. Check the app's `package` in `TV_APPS` by opening the app on the TV by hand and reading the widget's "Foreground:" line (the launch is confirmed against it). If the app ignores its `link`, find one it registers (the Home Assistant "Android TV Remote - App Links" community guide collects them) or install `adb` as a fallback.

**Open on TV: "The TV didn't open Wholphin"**
Wholphin has to be installed, signed in (with *sign in automatically* on, or the link's user switch fails), and recent enough to understand `wholphin://` links (the feature is experimental upstream). Test by hand from the Pi: `adb shell "am start -a android.intent.action.VIEW -d 'wholphin://play?serverId=<id>&userId=<id>&itemId=<id>'"` — the ids are shown in Jellyfin's `/Sessions` output. "Unable to resolve Intent" means the installed version doesn't register the link.

**Open on TV: the app opens but not on the title**
Check that the server and user ids are right: the dashboard gets the user from the TV app's Jellyfin session, so set `TV_JELLYFIN_USER_ID` if the TV is signed in as a different user than the one it finds.

## License

[MIT](LICENSE)
