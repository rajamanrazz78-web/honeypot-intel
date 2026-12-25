"""Tail both honeypot logs into SQLite, add GeoIP data, send alerts."""
import json, os, sqlite3, time, urllib.parse, urllib.request

DB = os.getenv("DB", "data/db/events.db")
SOURCES = {"web": os.getenv("WEB_LOG", "data/web/honeypot.jsonl"),
           "ssh": os.getenv("SSH_LOG", "data/cowrie/log/cowrie/cowrie.json")}
GEO = os.getenv("GEO", "data/geo")
TOKEN, CHAT = os.getenv("TG_TOKEN"), os.getenv("TG_CHAT")
alerted = set()


def reader(name):
    try:
        import geoip2.database
        return geoip2.database.Reader(f"{GEO}/{name}.mmdb")
    except (ImportError, OSError):
        return None


country_db, asn_db = reader("country"), reader("asn")


def enrich(ip):
    country = org = "Unknown"
    try:
        if country_db:
            country = country_db.country(ip).country.name or country
        if asn_db:
            org = asn_db.asn(ip).autonomous_system_organization or org
    except Exception:
        pass  # private or unlisted address
    return country, org


def parse(source, e):
    """Return (time, source, ip, kind, username, password, detail) or None."""
    if source == "web":
        if "method" not in e:
            return None
        form = urllib.parse.parse_qs(e.get("body", ""))
        return (e["time"], "web", e["ip"], ",".join(e["tags"]) or "request",
                form.get("username", [None])[0], form.get("password", [None])[0],
                f'{e["method"]} {e["path"]}')
    eid = e.get("eventid", "")
    if not eid.startswith(("cowrie.login.", "cowrie.command.", "cowrie.session.file_")):
        return None
    return (e.get("timestamp"), "ssh", e.get("src_ip"), eid.removeprefix("cowrie."),
            e.get("username"), e.get("password"), e.get("input") or e.get("url"))


def alert(ip, kind, detail):
    if not (TOKEN and CHAT) or (ip, kind) in alerted:
        return
    if not (kind.startswith("session.file_download") or "log4shell" in kind or "cmd_injection" in kind):
        return
    alerted.add((ip, kind))
    data = urllib.parse.urlencode({"chat_id": CHAT, "text": f"Honeypot: {kind} from {ip}\n{str(detail)[:300]}"}).encode()
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{TOKEN}/sendMessage", data, timeout=10)
    except OSError as err:
        print("alert failed:", err)


def connect():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    db = sqlite3.connect(DB)
    db.executescript("""
    PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS events(time, source, ip, kind, username, password, detail, country, org);
    CREATE TABLE IF NOT EXISTS offsets(path PRIMARY KEY, inode, pos);""")
    return db


def ingest(db, source, path):
    if not os.path.exists(path):
        return
    st = os.stat(path)
    inode, pos = db.execute("SELECT inode,pos FROM offsets WHERE path=?", (path,)).fetchone() or (st.st_ino, 0)
    if inode != st.st_ino or pos > st.st_size:  # rotated
        pos = 0
    with open(path, "rb") as f:
        f.seek(pos)
        for line in f:
            if not line.endswith(b"\n"):
                break  # half-written line, retry later
            pos += len(line)
            try:
                row = parse(source, json.loads(line))
            except (ValueError, KeyError, TypeError):
                continue
            if row:
                db.execute("INSERT INTO events VALUES(?,?,?,?,?,?,?,?,?)", row + enrich(row[2]))
                alert(row[2], row[3], row[6])
    db.execute("REPLACE INTO offsets VALUES(?,?,?)", (path, st.st_ino, pos))
    db.commit()


if __name__ == "__main__":
    db = connect()
    while True:
        for source, path in SOURCES.items():
            ingest(db, source, path)
        time.sleep(5)
