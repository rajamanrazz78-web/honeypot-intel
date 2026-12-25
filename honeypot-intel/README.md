# Honeypot Threat Intelligence Dashboard

Web + SSH honeypots -> ingest (GeoIP, alerts) -> SQLite -> Streamlit

## Run (isolated Ubuntu VM only)
    sudo apt install -y docker.io docker-compose-v2 unzip
    mkdir -p data/web data/db data/geo
    sudo chown 65534:65534 data/web
    sudo docker rm -f honeypot      # only if the earlier container is running
    sudo docker compose up -d --build

## Test (on the VM)
    curl http://localhost/.env
    ssh -p 2222 root@localhost

## View the dashboard (from your laptop)
    ssh -L 8501:localhost:8501 ubuntu@VM_IP
Then open http://localhost:8501. Never expose port 8501 publicly.

## Optional
- GeoIP: download the free DB-IP "IP to Country Lite" and "IP to ASN Lite" MMDB files,
  save as data/geo/country.mmdb and data/geo/asn.mmdb, then restart ingest.
  Credit DB-IP in your write-up.
- Alerts: put TG_TOKEN=... and TG_CHAT=... in a .env file.
- Real SSH traffic: move your admin SSH to another port first, open it in the firewall,
  confirm you can log in, then change "2222:2222" to "22:2222". Otherwise open port 2222.

Attackers may make Cowrie download real malware. Never run or open captured files.
