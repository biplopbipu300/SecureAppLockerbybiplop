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
    if (path.startsWith("/api/") || path === "/api" ||
        path.startsWith("/ws/") || path === "/ws" ||
        path === "/healthz") {
      const id = env.RELAY.idFromName("relay");
      return env.RELAY.get(id).fetch(request);
    }
    // Anything else that reached the Worker has no static asset.
    // Hand it to the assets binding (serves index.html for "/"
    // if it ever lands here) and let it 404 the rest.
    if (env.ASSETS) {
      const asset = await env.ASSETS.fetch(request);
      if (asset.status === 204 || asset.status === 304) return asset;
      // _headers covers direct asset hits; when the Worker proxies
      // the fallback, make sure the shell still gets its headers.
      const headers = new Headers(asset.headers);
      headers.set("X-Content-Type-Options", "nosniff");
      headers.set("Referrer-Policy", "no-referrer");
      headers.set("X-Frame-Options", "DENY");
      if (!headers.has("Content-Security-Policy")) {
        headers.set("Content-Security-Policy",
          "default-src 'self'; script-src 'self'; style-src 'self'; " +
          "img-src 'self' data:; connect-src 'self'; " +
          "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; " +
          "object-src 'none'; manifest-src 'self'; worker-src 'self'");
      }
      return new Response(asset.body, {
        status: asset.status, statusText: asset.statusText, headers,
      });
    }
    return new Response("Not found.", {
      status: 404,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      },
    });
  },
};
