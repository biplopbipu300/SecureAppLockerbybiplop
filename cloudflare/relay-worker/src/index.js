// SecureAppLocker relay — Cloudflare Workers entrypoint.
//
// Plain JavaScript, zero dependencies: wrangler bundles it as-is,
// `node --check` validates it, and there is no build step or
// node_modules to keep alive. (TypeScript would need tooling for
// no runtime benefit at this size.)
//
// Routing: Workers Static Assets serves the PWA shell from
// SecureAppLocker.Relay/wwwroot (single source of truth, shared
// with the ASP.NET relay) without invoking this Worker. Only
// paths with no matching asset reach fetch() below: the API,
// health check, and WebSocket endpoints, all forwarded to the
// single RelayDO Durable Object that owns state + device sockets.

import { RelayDO } from "./relay.js";

export { RelayDO };

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (path.startsWith("/api/") || path.startsWith("/ws/") ||
        path === "/healthz") {
      const id = env.RELAY.idFromName("relay");
      return env.RELAY.get(id).fetch(request);
    }
    // Anything else that reached the Worker has no static asset.
    // Hand it to the assets binding (serves index.html for "/"
    // if it ever lands here) and let it 404 the rest.
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return new Response("Not found.", { status: 404 });
  },
};
