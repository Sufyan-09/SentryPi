# SentryPi — Deployment: TLS Reverse Proxy

SentryPi's Flask application must **never** be exposed directly to the LAN. It binds
to `127.0.0.1:5000` only, and all management traffic is terminated by a reverse
proxy (Caddy or nginx) that provides TLS, security headers, and rate-limit
awareness via `X-Forwarded-For`.

This guide covers:
1. Why a reverse proxy is mandatory
2. Caddy setup (recommended — automatic certificate management)
3. nginx setup (alternative)
4. Obtaining certificates (Let's Encrypt or local CA)
5. systemd units for the proxy
6. Verification checklist
7. Certificate renewal

## 1. Why a reverse proxy is mandatory

The Flask/Werkzeug development server is **not** suitable for production
traffic (see `src/sentrypi/app.py` — it refuses to start when
`SENTRYPI_PRODUCTION=1`). A reverse proxy provides:

* **TLS termination** — management credentials and alert data never travel in
  cleartext.
* **Security headers** — CSP, HSTS, X-Content-Type-Options, X-Frame-Options,
  Referrer-Policy, Permissions-Policy are all set by the proxy as a defense-in-
  depth layer (SentryPi sets its own CSP too).
* **Real client IP** — `X-Forwarded-For` is forwarded so Flask-Limiter rate
  limits are per-client, not per-proxy.
* **Request size limits** — protects the Flask app from oversized bodies.
* **Single entry point** — one port (443) to firewall, one certificate to manage.

## 2. Caddy setup (recommended)

Caddy automatically obtains and renews Let's Encrypt certificates via ACME.

### Install Caddy

```bash
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian/deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update
sudo apt install caddy
```

### Configure

Copy `deploy/caddy/Caddyfile.example` to `/etc/caddy/Caddyfile` and edit:

* `<pi-lan-ip-or-hostname>` → the IP or hostname you will use to reach the Pi
  from your management machine.
* Email → an address for Let's Encrypt account/recovery notices.

For a pure LAN deployment without a public domain, use the Pi's LAN IP as the
site address. Caddy will provision a certificate from its internal CA; client
machines must trust that CA. For a publicly trusted certificate, use a real
hostname pointed at the Pi and the default Let's Encrypt production CA.

### Run

```bash
sudo caddy reload --config /etc/caddy/Caddyfile   # or: sudo systemctl restart caddy
```

### systemd unit

Caddy installs its own `caddy.service` on Debian. Enable it:

```bash
sudo systemctl enable --now caddy
```

## 3. nginx setup (alternative)

Copy `deploy/nginx/sentrypi.conf.example` to `/etc/nginx/conf.d/sentrypi.conf`
and edit the certificate paths and hostname.

```bash
sudo apt install nginx
sudo nginx -t
sudo systemctl enable --now nginx
```

## 4. Certificates

### Let's Encrypt (public hostname)

If the Pi has a public hostname (e.g. `sentrypi.example.com`) reachable from the
internet, Caddy obtains a certificate automatically. For nginx, use certbot:

```bash
sudo apt install certbot python3-certbot-nginx
sudo certbot --nginx -d sentrypi.example.com
sudo certbot renew --dry-run   # verify renewal works
```

### Local CA (air-gapped or LAN-only)

If the appliance never touches the internet, generate a local CA:

```bash
# On the Pi:
sudo apt install -y openssl
sudo openssl genrsa -out /etc/caddy/ca.key 4096
sudo openssl req -x509 -new -nodes -key /etc/caddy/ca.key -sha256 -days 3650 \
    -subj "/CN=SentryPi Local CA" -out /etc/caddy/ca.crt

# On each client machine, import /etc/caddy/ca.crt as a trusted root CA.
# Then the browser trusts https://<pi-lan-ip> without warnings.
```

Distribute `ca.crt` to every admin machine and import it into the OS trust store
(and into the browser, if it does not use the OS store).

## 5. systemd units

The Flask appliance and the proxy are separate services:

* `sentrypi.service` — Flask app on `127.0.0.1:5000` (unprivileged, loopback only)
* `caddy.service` / `nginx.service` — reverse proxy on `0.0.0.0:443` (TLS)

The proxy depends on the appliance being up:

```ini
# /etc/systemd/system/caddy.service.d/override.conf (example)
[Unit]
After=sentrypi.service
Wants=sentrypi.service
```

## 6. Verification checklist

```
# From a management machine on the same LAN:
curl -kI https://<pi-lan-ip>/                # 200, HSTS header present
curl -I http://<pi-lan-ip>/                  # 308 redirect to HTTPS
curl -k https://<pi-lan-ip>/api/v1/health    # 200 JSON from the Flask app
curl -k http://<pi-lan-ip>:5000/             # connection refused (not exposed)
openssl s_client -connect <pi-lan-ip>:443    # valid certificate chain
```

## 7. Certificate renewal

* Caddy: renews automatically via ACME. No action required.
* nginx + certbot: `sudo certbot renew --quiet` runs twice daily via systemd
  timer. Verify with `certbot renew --dry-run`.
* Local CA: regenerate `ca.crt` when it expires (default 10 years) and
  re-import on all clients.

## 8. What is NOT covered

* This proxy only terminates management traffic (the Flask dashboard/API).
* Snort runs as a separate IDS process on the data bridge (`br0`) and does not
  pass through this proxy.
* The proxy does **not** change router/firewall/DNS settings automatically.
* This is not a WAF — it is a TLS-terminating reverse proxy only.
