# AppLock by Biplop relay — Cloudflare Workers (free, no card)

The zero-cost relay option: one Worker + one Durable Object
(SQLite) on the Cloudflare Workers **Free plan**. No server, no
card, HTTPS on a free `*.workers.dev` subdomain. Same API, PWA,
pairing, permissions, audit, and signed-command security as the
ASP.NET relay (`SecureAppLocker.Relay`).

Full architecture, protocol, quota math, security notes, and test
checklist: [../../docs/CLOUDFLARE-RELAY.md](../../docs/CLOUDFLARE-RELAY.md).

## Deploy

1. Create a free account at <https://dash.cloudflare.com/sign-up>
   (no card) and verify your email. Choose a `workers.dev`
   subdomain when prompted.
2. From this folder:
   ```bash
   npm install        # wrangler (dev dependency)
   npx wrangler login
   npm run deploy
   ```
   Or use the dashboard Git integration with root directory
   `cloudflare/relay-worker` and deploy command `npx wrangler deploy`.
3. Open `https://secureapplocker-relay.<your-subdomain>.workers.dev`,
   create the admin account (first run only), generate a pairing
   code, and pair each PC from Manager → Protection → Remote
   Access using that URL. The agent auto-selects the WebSocket
   transport for `*.workers.dev` (pairing response also carries
   `transport: "websocket"`, so custom domains work too).

## Develop / test

```bash
npm test        # zero-dependency logic test (Node >= 22)
npm run check   # node --check on all sources
npm run dev     # wrangler dev, local DO/SQLite, http://localhost:8787
npm run tail    # live logs of the deployed Worker
```

Plain JavaScript, zero runtime dependencies. The PWA shell is
served from `../../SecureAppLocker.Relay/wwwroot` (shared with the
ASP.NET relay) via Workers Static Assets.
