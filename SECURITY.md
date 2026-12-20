# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `cytoscape-paymos`, please disclose it responsibly by emailing **security@paymos.io** rather than opening a public GitHub issue.

Please include:
- A clear description of the vulnerability and its impact.
- Minimal reproduction steps or a failing test case.
- The version of `cytoscape-paymos`, `cytoscape`, and Node.js / browser runtime affected.

Paymos Labs acknowledges security reports within 2 business days and coordinates fixes and advisories with reporters.

## Security Architecture Highlights

- **Browser/Server Credential Separation**: The browser-safe main entrypoint (`cytoscape-paymos`) contains zero `node:*`, `Buffer`, `process`, or credential-signing code and rejects any Paymos API keys, signing secrets, or webhook secrets passed into graph controller options or graph element data.
- **O(N) Secret Scrubbing**: Every graph node/edge payload and `exportPaymosGraphJson(cy)` output is scrubbed through the linear-time redactor (`redactSecrets` / `redactObject`) with depth `> 16` fail-closed protection and zero raw secrets or `javascript:` URLs.
- **Hosted Checkout URL Allowlist**: Only `https://checkout.paymos.io/invoice/{invoice_id}` and `https://pay.paymos.io/i/{invoice_id}` bound to the exact `invoice_id` are accepted.
- **DNS-Pinned SSRF Protection**: `cytoscape-paymos/server` resolves DNS once, validates every resolved IPv4/IPv6 address against an allowlist-first IPv6 `2000::/3` + full IPv4 private/metadata/reserved denylist, pins the verified IP directly on socket connect (`agent: false`), forbids 3xx redirects, enforces wall-clock Slowloris deadlines, and caps upstream responses at `1 MiB`.
- **Constant-Time Webhook Verification & Bounded Replay Protection**: Dual-secret HMAC-SHA256 verification on exact raw bytes, strict framing (`405` before `413` before `415` before body read), `Connection: close` teardown on pre-body/oversized/timeout errors, and a bounded min-heap TTL replay store failing closed with HTTP `503` when saturated.
