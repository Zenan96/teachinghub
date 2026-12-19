# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Local-First Security Boundaries

TeachingHub is designed exclusively for **single-user local loopback operation** (`127.0.0.1`, `::1`, or `localhost`). It is **not** designed to be exposed directly to LANs, public networks, or shared multi-tenant hosts.

Key fail-closed invariants enforced by the software:

1. **Loopback-Only Binding**: Non-loopback bind addresses (`0.0.0.0`, `::`, LAN IPs, hostnames) are rejected at configuration load and server startup.
2. **Host, Origin, and Dual Same-Origin CSRF Enforcement**:
   - Every `GET` request verifies a single exact loopback `Host` header and rejects cross-origin `Origin` / `Sec-Fetch-Site` requests.
   - Every state-mutating `POST` request requires `Content-Type: application/json`, an exact same-origin `Origin`, and `Sec-Fetch-Site: same-origin`.
3. **Workspace Path Containment & Symlink Defense**: All managed reads, writes, snapshot generations, and served files must resolve strictly inside the configured workspace with symlink traversal rejected fail-closed.
4. **External Active Content Isolation**:
   - Projection defaults to `projection.static_only: true` (server-sanitized static HTML with scripts, event handlers, meta refreshes, iframes, and external URLs stripped).
   - Opt-in active HTML decks are hosted on a separate read-only, zero-API stage origin via per-session opaque lease paths (`/s/<lease_token>/...`), loaded inside `<iframe sandbox="allow-scripts" referrerpolicy="no-referrer">` without `allow-same-origin`, constrained by parent `frame-src` + stage offline CSP.
5. **Independent Student Handout Grants**: Scanner heuristics and `BUILD.json` metadata never auto-authorize student handouts. Display requires an explicit teacher grant, live file size/SHA-256 match, fail-closed document role metadata verification, and slot-content drift protection.
6. **Zero Auto-Execution of Workspace QA Hooks**: Workspace-declared hooks in `teachinghub.json` are never executed automatically. External hooks run only when explicitly authorized on the local CLI with an exact absolute path and pinned 64-hex SHA-256 digest.

See [docs/SECURITY.md](docs/SECURITY.md) for the complete threat model and verification matrix.

## Reporting a Vulnerability

If you discover a security vulnerability in TeachingHub, please **do not** open a public issue with exploit details.

1. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab) so maintainers can investigate and prepare a fix privately.
2. Include the affected TeachingHub version, Python/browser versions, minimal synthetic reproduction steps (never include real student or private course data), and expected vs. observed behavior.
3. Maintainers aim to acknowledge reports within 7 days and coordinate disclosure once a tested fix and regression negative control are ready.
