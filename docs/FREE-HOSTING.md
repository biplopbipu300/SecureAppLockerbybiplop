# AppLock by Biplop — free + reliable relay hosting

Goal for the AppLock by Biplop relay: $0/month, always-on, HTTPS,
persistent disk, live WebSocket connections.

## Recommended: Cloudflare Workers (free, no card) — already deployed

The production relay runs on Cloudflare Workers + Durable Objects
(free plan, no card, HTTPS on a free `*.workers.dev` subdomain):
<https://applockbybiplop.biplopbipu300.workers.dev>. See
[CLOUDFLARE-RELAY.md](CLOUDFLARE-RELAY.md). The options below are only
for self-hosting the ASP.NET relay instead; note Oracle signup needs a
card for verification, which breaks the no-card constraint.

## Alternative: Oracle Cloud Always Free VM

- Always Free Ampere A1: 2 OCPU / 12 GB RAM, 200 GB storage, 10 TB/month
  outbound (2026 limits; older guides say 4/24). Far more than the relay needs.
- Caveats: signup needs a card for verification (not charged within Always
  Free limits); A1 capacity can be scarce in popular regions (retry / pick a
  less popular home region — home region cannot be changed later); idle
  Always Free instances may be reclaimed if utilization stays very low.
  Converting the account to Pay As You Go (still $0 within Always Free
  limits) is the commonly used way to avoid idle reclamation and capacity
  limits; set a budget alert at $1 to be safe.
- Free HTTPS hostname: DuckDNS subdomain (e.g. `mylocker.duckdns.org`)
  pointing at the VM public IP; Caddy in the compose stack gets a real
  Let's Encrypt certificate automatically.

### Steps
1. Create Oracle Cloud account, choose home region near you.
2. Create VM: Ubuntu, Ampere A1 Flex, 1-2 OCPU / 6-12 GB (Always Free),
   add your SSH key. Note the public IP.
3. Networking: in the VCN security list, allow ingress TCP 80 and 443
   from 0.0.0.0/0 (SSH 22 ideally only from your IP).
4. DuckDNS: create subdomain, set it to the VM public IP.
5. SSH in and run:
   ```bash
   curl -fsSL https://raw.githubusercontent.com/biplopbipu300/SecureAppLockerbybiplop/main/deploy/setup-vm.sh -o setup-vm.sh
   RELAY_DOMAIN=mylocker.duckdns.org bash setup-vm.sh
   ```
   (If the repo is private, copy the `deploy/` folder to the VM instead.)
6. Open `https://mylocker.duckdns.org`, create the admin account,
   generate a pairing code, pair PCs from Manager → Remote Access.
7. Back up the `relay_data` Docker volume regularly (accounts, devices,
   audit, signing key). Losing it means re-pairing every device.

Updates: `docker compose -f deploy/docker-compose.prod.yml pull && docker compose -f deploy/docker-compose.prod.yml up -d`

## Alternative: Google Cloud e2-micro (Always Free)

One e2-micro (1 GB RAM) + 30 GB standard disk free in us-west1/us-central1/
us-east1 only. External IPv4 costs ~$3.65/month, which breaks "$0" unless
you use IPv6-only + Cloudflare Tunnel. Oracle is the better free fit.

## Not suitable
- Firebase Hosting / Netlify / Cloudflare Pages: static + serverless only;
  no persistent WebSocket server or disk. (Cloudflare **Workers +
  Durable Objects** is different — that is the recommended relay above.)
- Render free: sleeps after 15 min idle, device connections drop.
- Cloud Run / Cloudflare Containers: scale-to-zero + ephemeral disk;
  always-on costs more than a small VPS.
