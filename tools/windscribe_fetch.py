#!/usr/bin/python3 -I
"""Make Windscribe WireGuard .conf files for windscribe-switch.

Takes ONE config you downloaded from Windscribe (for your PrivateKey, Address
and PresharedKey, which are the same for every server) and combines it with
Windscribe's public server list. No login, password or cookie needed.

  ./windscribe_fetch.py --source Windscribe-X-WG.conf --list
  sudo ./windscribe_fetch.py --source Windscribe-X-WG.conf boston "us east"

--search / --add are what the dashboard's "Update locations" panel runs:
  sudo ./windscribe_fetch.py --search toronto      (prints JSON)
  sudo ./windscribe_fetch.py --add Toronto-The-6   (needs one saved .conf for your keys)
They take plain words/names only, never other flags.

--refresh needs no source: it updates the server key and endpoint in the
.conf files you already have, keeping a .bak of each one it changes. The
dashboard's "Update locations" button runs it (installed as
/usr/local/bin/windscribe-fetch).
"""
import argparse
import base64
import configparser
import json
import os
import re
import sys
import time
import unicodedata
import urllib.request
from pathlib import Path

LIST_URL = "https://assets.windscribe.com/serverlist/mob-v2/1/{}"
HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$")

# Windscribe's server list has no per-city P2P flag, so these come from
# https://windscribe.com/knowledge-base/articles/does-windscribe-allow-peer-to-peer-p2p-traffic
# (page dated 2025-10-23). Edit them if Windscribe changes that page.
NO_P2P_COUNTRIES = {
    "cyprus", "lithuania", "albania", "bosnia", "india", "russia", "south africa",
    "indonesia", "philippines", "south korea", "thailand",
}
NO_P2P_CITIES = {  # "<city>-<nick>" as this script names locations
    "bend-oregon-trail", "santa-clara-inside", "charlotte-earnhardt", "boston-mit",
    "tampa-cuban-sandwich", "philadelphia-fresh-prince", "philadelphia-sunny",
}


def clean(text):
    """ASCII letters, digits and dashes only, so it is safe in a filename."""
    text = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode()
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")


def valid_key(key):
    try:
        return len(base64.b64decode(key, validate=True)) == 32
    except (TypeError, ValueError):
        return False


def read_source(path):
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        if not cp.read(path, encoding="utf-8-sig"):
            sys.exit(f"Can't read {path}")
        iface, peer = cp["Interface"], cp["Peer"]
        src = {
            "PrivateKey": iface["PrivateKey"],
            "Address": iface["Address"],
            "PresharedKey": peer["PresharedKey"],
            "port": peer["Endpoint"].rsplit(":", 1)[1],
        }
    except (configparser.Error, KeyError, IndexError) as e:
        sys.exit(f"{path} doesn't look like a Windscribe WireGuard config: {e!r}")
    return src


def load_list(from_file):
    if from_file:
        return json.loads(Path(from_file).read_text())
    req = urllib.request.Request(
        LIST_URL.format(int(time.time())), headers={"User-Agent": "windscribe-fetch"}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def locations(data):
    """Return {name: (region, public_key, host, host_is_wg_endpoint, no_p2p)}."""
    found = {}
    for region in data.get("data", []):
        for group in region.get("groups") or []:
            key = group.get("wg_pubkey")
            nodes = group.get("nodes") or group.get("hosts") or []
            host = group.get("wg_endpoint") or next(
                (n["hostname"] for n in nodes if n.get("hostname")), ""
            )
            name = "-".join(filter(None, (clean(group.get("city", "")), clean(group.get("nick", "")))))
            if not (name and valid_key(key) and HOST_RE.match(host)):
                continue
            unique, n = name, 2
            while unique in found:
                unique, n = f"{name}-{n}", n + 1
            # P2P: the list's own region flag ("p2p": 0 = blocked) or a per-group one if
            # it ever appears, plus Windscribe's published no-P2P countries and cities.
            no_p2p = (
                region.get("p2p") == 0
                or group.get("p2p") == 0
                or str(region.get("name", "")).strip().lower() in NO_P2P_COUNTRIES
                or name.lower() in NO_P2P_CITIES
            )
            found[unique] = (str(region.get("name", "?")), key, host,
                             bool(group.get("wg_endpoint")), no_p2p)
    return found


def location_name(path):
    """Same naming rule as windscribe-switch's derive_name."""
    base = re.sub(r"^[Ww]indscribe-", "", path.stem)
    base = re.sub(r"-(WG|wg)$", "", base)
    return re.sub(r"[^A-Za-z0-9_-]+", "-", base).strip("-")


def set_value(text, key, value):
    return re.sub(
        rf"(?im)^([ \t]*{key}[ \t]*=[ \t]*)[^\r\n]*", lambda m: m.group(1) + value, text
    )


NO_P2P_FILE = "no-p2p.txt"


def save_no_p2p(out, flags):
    """Keep out/no-p2p.txt (one location name per line) up to date for the
    names in `flags` ({name: blocked}). windscribe-switch reads it."""
    path = out / NO_P2P_FILE
    names = set(path.read_text().split()) if path.exists() else set()
    new = (names - set(flags)) | {n for n, blocked in flags.items() if blocked}
    if new != names and (new or path.exists()):
        path.write_text("".join(f"{n}\n" for n in sorted(new)))


def refresh(out, found):
    by_name = {name.lower(): v for name, v in found.items()}
    updated, unchanged, unmatched = [], 0, []
    flags = {}
    for path in sorted(out.glob("*.conf")):
        name = location_name(path)
        if name.lower() not in by_name:
            unmatched.append(name)
            continue
        _, key, host, is_endpoint, no_p2p = by_name[name.lower()]
        flags[name] = no_p2p
        old = path.read_bytes().decode("utf-8-sig")
        new = set_value(old, "PublicKey", key)
        port = re.search(r"(?im)^[ \t]*Endpoint[ \t]*=.*:(\d+)[ \t]*\r?$", old)
        # Without a wg_endpoint in the list, keep the host that already works.
        if port and is_endpoint:
            new = set_value(new, "Endpoint", f"{host}:{port.group(1)}")
        if new == old:
            unchanged += 1
            continue
        path.with_name(path.name + ".bak").write_bytes(path.read_bytes())
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_bytes(new.encode())
        os.replace(tmp, path)
        updated.append(name)
    save_no_p2p(out, flags)
    for name in updated:
        print(f"Updated: {name}")
    for name in unmatched:
        print(f"Not in server list: {name}")
    print(f"Summary: {len(updated)} updated, {unchanged} unchanged, {len(unmatched)} not matched")


DEFAULT_OUT = "/etc/wireguard/locations"
NAME_ARG_RE = re.compile(r"^[A-Za-z0-9_-]+$")
MAX_RESULTS = 40
MAX_ADD = 20


def write_conf(path, src, key, host):
    path.write_text(
        f"[Interface]\nPrivateKey = {src['PrivateKey']}\nAddress = {src['Address']}\n\n"
        f"[Peer]\nPublicKey = {key}\nPresharedKey = {src['PresharedKey']}\n"
        f"Endpoint = {host}:{src['port']}\n"
    )
    path.chmod(0o600)


def saved_names(out):
    names = {location_name(p).lower() for p in out.glob("*.conf")}
    return names | {p.stem.lower() for p in out.glob("*.env")}


def pick_source(out):
    """Keys for new locations come from any config you already have saved."""
    for path in sorted(out.glob("*.conf")):
        try:
            return read_source(path)
        except SystemExit:
            continue
    sys.exit(f"No usable saved .conf in {out} to take your keys from. "
             "Add one location by hand first (see the README).")


def web_mode(mode, argv, out=None, server_list=None):
    """--search WORDS... / --add NAMES... for the dashboard. Arguments are plain
    words or names only: anything starting with '-' is refused, because sudoers
    can only allow these commands with a wildcard."""
    out = out or Path(DEFAULT_OUT)
    os.umask(0o077)
    if any(a.startswith("-") for a in argv):
        sys.exit("Unexpected option")
    try:
        found = locations(load_list(server_list))
    except (OSError, ValueError, AttributeError) as e:
        sys.exit(f"Couldn't get the server list: {e}")
    if not found:
        sys.exit("No usable locations in the server list (has its format changed?)")
    existing = saved_names(out)

    if mode == "--search":
        words = [w.lower() for a in argv for w in re.split(r"[\s_-]+", a) if w]
        if not words or len(" ".join(argv)) > 60:
            sys.exit("Give 1 to 60 characters to search for")
        results = [
            {"name": name, "region": region, "no_p2p": no_p2p, "saved": name.lower() in existing}
            for name, (region, _, _, _, no_p2p) in sorted(found.items())
            if all(w in f"{region} {name}".lower() for w in words)
        ]
        print(json.dumps({"results": results[:MAX_RESULTS], "total": len(results)}))
        return

    if not argv or len(argv) > MAX_ADD:
        sys.exit(f"Give 1 to {MAX_ADD} location names")
    for name in argv:
        if not NAME_ARG_RE.match(name) or name not in found:
            sys.exit(f"Unknown location: {name}")
    src = pick_source(out)
    added, skipped, flags = [], [], {}
    try:
        for name in argv:
            if name.lower() in existing:
                skipped.append(name)
                continue
            _, key, host, _, no_p2p = found[name]
            write_conf(out / f"Windscribe-{name}-WG.conf", src, key, host)
            flags[name] = no_p2p
            added.append(name)
        save_no_p2p(out, flags)
    except OSError as e:
        sys.exit(f"Couldn't write to {out}: {e}")
    print(json.dumps({"added": added, "skipped": skipped}))


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("--search", "--add"):
        web_mode(sys.argv[1], sys.argv[2:])
        return
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("filters", nargs="*", help="match against region or location name")
    ap.add_argument("--source", help="a .conf downloaded from Windscribe")
    ap.add_argument("--refresh", action="store_true", help="update existing .conf files only")
    ap.add_argument("--out", default="/etc/wireguard/locations", help="default: %(default)s")
    ap.add_argument("--list", action="store_true", help="show matches, write nothing")
    ap.add_argument("--all", action="store_true", help="write every location")
    ap.add_argument("--force", action="store_true", help="overwrite existing files")
    ap.add_argument("--server-list", help="use a saved server list JSON instead of downloading")
    args = ap.parse_args()

    if not (args.source or args.refresh):
        ap.error("--source is required unless you use --refresh")
    src = None if args.refresh else read_source(args.source)
    os.umask(0o077)  # the files hold your private key
    try:
        found = locations(load_list(args.server_list))
    except (OSError, ValueError, AttributeError) as e:
        sys.exit(f"Couldn't get the server list: {e}")
    if not found:
        sys.exit("No usable locations in the server list (has its format changed?)")

    if args.refresh:
        try:
            refresh(Path(args.out), found)
        except (OSError, UnicodeError) as e:
            sys.exit(f"Refresh failed: {e}")
        return

    wanted = [clean(f).lower() for f in args.filters]
    picked = {
        name: v for name, v in sorted(found.items())
        if not wanted or any(w in f"{clean(v[0])} {name}".lower() for w in wanted)
    }
    if not picked:
        sys.exit("Nothing matched. Try --list with no filters.")
    if args.list:
        for name, (region, _, host, _, no_p2p) in picked.items():
            print(f"{name:35} {region:20} {host}" + ("   no P2P" if no_p2p else ""))
        return
    if not args.filters and not args.all:
        sys.exit(f"Name some locations, or use --all to write all {len(found)}.")

    out = Path(args.out)
    wrote = skipped = 0
    try:
        out.mkdir(parents=True, exist_ok=True)
        flags = {}
        for name, (_, key, host, _, no_p2p) in picked.items():
            flags[name] = no_p2p
            path = out / f"Windscribe-{name}-WG.conf"
            if path.exists() and not args.force:
                skipped += 1
                continue
            write_conf(path, src, key, host)
            wrote += 1
        save_no_p2p(out, flags)
    except PermissionError:
        sys.exit(f"No permission to write to {out}. Run with sudo.")
    print(f"Wrote {wrote} file(s) to {out}; skipped {skipped} that already existed.")


if __name__ == "__main__":
    main()
