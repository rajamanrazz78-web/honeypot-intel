# Honeypot Threat Intelligence Dashboard

A small honeypot lab that captures web and SSH attack attempts and shows them on a dashboard.

```
Web honeypot (Python) ──┐
                        ├──> ingest.py ──> SQLite ──> Streamlit dashboard
Cowrie (SSH honeypot) ──┘        └──> Telegram alerts (optional)
```

## Features

- Low-interaction HTTP honeypot with fake admin login pages and a bait `.env`
- Attack tagging with regex rules (SQL injection, XSS, path traversal, Log4Shell and more)
- SSH honeypot using [Cowrie](https://github.com/cowrie/cowrie)
- Optional GeoIP enrichment (country and network)
- Dashboard with top IPs, usernames, passwords and events per hour
- Docker Compose setup

## Project structure

| File | Purpose |
|---|---|
| `honeypot.py` | Web honeypot |
| `ingest.py` | Loads logs into SQLite, adds GeoIP, sends alerts |
| `dashboard.py` | Streamlit dashboard |
| `docker-compose.yml` | Runs all four services |

## Run locally (Windows, Docker Desktop)

```powershell
git clone https://github.com/rajamanrazz78-web/honeypot-intel.git
cd honeypot-intel
mkdir data\web, data\db, data\geo -Force
docker compose up -d --build
```

## Run on an isolated Linux VM

```bash
git clone https://github.com/rajamanrazz78-web/honeypot-intel.git
cd honeypot-intel
mkdir -p data/web data/db data/geo
sudo chown 65534:65534 data/web
sudo docker compose up -d --build
```

## Test

```bash
curl http://localhost/.env        # use curl.exe in PowerShell
ssh -p 2222 root@localhost
```

Dashboard: http://localhost:8501 (on a VM, use `ssh -L 8501:localhost:8501 user@VM_IP`).

Stop with `docker compose down`.

## Optional setup

- **GeoIP:** save DB-IP Lite country and ASN files as `data/geo/country.mmdb` and `data/geo/asn.mmdb`, then run `docker compose restart ingest`. Credit DB-IP if you use them.
- **Alerts:** add `TG_TOKEN` and `TG_CHAT` to a `.env` file.

## Safety

- Deploy only on an isolated VM that holds nothing valuable.
- Never expose port 8501 publicly.
- Logs can contain real passwords and malicious content. Do not commit them.
- Never open or run files captured by Cowrie.
