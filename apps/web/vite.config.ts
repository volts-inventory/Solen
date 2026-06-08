import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

// Injects the Content-Security-Policy and referrer <meta> tags into the
// built index.html — and ONLY the built one. apply: 'build' keeps this plugin
// out of the dev server, where script-src 'self' (no 'unsafe-inline') and
// connect-src 'self' (no ws:) would otherwise block Vite's React-Refresh
// inline preamble and the HMR websocket, breaking hot reload.
//
// Why CSP at all: the org token (which authorises destructive
// kill/quarantine/decommission actions) lives in localStorage, so a single
// script injection could exfiltrate it. This CSP locks the origins scripts
// can load from and where the page may connect, shrinking the XSS blast
// radius. It is best served as a real HTTP header by the backend / reverse
// proxy (a <meta> CSP cannot express frame-ancestors), but these meta tags are
// the minimum baseline that ships with the built SPA itself.
//
// NOTE for ops: also send these as response headers at the proxy —
//   Content-Security-Policy: frame-ancestors 'none'
//   X-Frame-Options: DENY
//   Referrer-Policy: no-referrer
//   X-Content-Type-Options: nosniff
// frame-ancestors is ignored in <meta> form, so clickjacking protection
// must come from the header.
//
// All API calls are same-origin (/v1/* served by the backend or dev proxy),
// so connect-src 'self' is sufficient. 'unsafe-inline' on style-src is
// required because the app uses inline style attributes.
const CSP =
  "default-src 'self'; connect-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

function cspMeta(): Plugin {
  return {
    name: 'solen-csp-meta',
    apply: 'build',
    transformIndexHtml(html) {
      return html.replace(
        '</title>',
        `</title>\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />\n    <meta name="referrer" content="no-referrer" />`,
      );
    },
  };
}

// During dev we proxy /v1/* to the backend so the SPA can use same-origin
// requests and the org-token cookie/header story stays simple. In prod the
// SPA is served from the same origin as the backend (or behind a reverse
// proxy that does the same /v1 routing), so no proxy is needed there.
const BACKEND = process.env.SOLEN_BACKEND_URL || 'http://127.0.0.1:8000';

export default defineConfig({
  plugins: [react(), cspMeta()],
  server: {
    port: 5173,
    proxy: {
      '/v1': { target: BACKEND, changeOrigin: true },
      '/healthz': { target: BACKEND, changeOrigin: true },
      '/readyz': { target: BACKEND, changeOrigin: true },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: true,
  },
});
