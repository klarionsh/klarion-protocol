# Klarion Guard Signed Edge Wire Protocol (v1)

This specification defines the cryptographic transport, canonical hashing and HTTP enforcement contract between any Klarion Guard edge SDK and a Klarion Guard decision gateway (`https://klarion.sh` or Self-Hosted Enterprise).

---

## 1. Endpoint & Transport Security

- **Method & Path**: `POST /v1/decision`
- **Scheme**: MUST be `https://` in production (`http://` permitted strictly on loopback `localhost`, `127.0.0.1` or `::1` for local testing).
- **Redirects**: Clients MUST disable HTTP redirects (`redirect: error` / `Policy::none()`).
- **Budget**: Recommended timeout is **150 ms** with fail-open default (`failClosed: false`).
- **Payload Caps**:
  - Request JSON body: maximum **4,096 UTF-8 bytes**.
  - Response JSON body: clients MUST cap reads at **262,144 bytes (256 KiB)** and reject invalid UTF-8.

---

## 2. Per-Request HMAC-SHA256 Authentication

Every decision request MUST include:

| Header | Format | Rules |
| :--- | :--- | :--- |
| `Content-Type` | `application/json` | Exact raw UTF-8 bytes signed below |
| `X-Guard-Time` | Unix epoch milliseconds (13 digits) | Valid within `±30,000 ms` of gateway clock |
| `X-Guard-Nonce` | Lowercase UUID v4 (36 chars) | Single-use; replay returns `409 Conflict` |
| `X-Guard-Signature` | 64-char lowercase hex | `HMAC-SHA256(secret, "{ts}\n{nonce}\n" + raw_body_bytes)` |
| `X-Guard-Accept-Response-Mac` | `v1` | Requests signed `v1` response authentication |

---

## 3. Response MAC Verification (`v1`)

When `X-Guard-Accept-Response-Mac: v1` is sent and the gateway returns `200 OK`, it attaches:

```text
X-Guard-Response-Mac: v1=<64-char lowercase hex>
```

Clients MUST verify in **constant time** (within 30 seconds of request start) that `X-Guard-Response-Mac` equals:

```text
"v1=" + hex(HMAC-SHA256(
  secret,
  "klarion.guard/decision-response/v1\n200\n"
  + ts + "\n"
  + nonce + "\n"
  + request_signature + "\n"
  + raw_response_bytes
))
```

Any mismatch MUST be treated as a tampered response (`fail-open:invalid-response-mac` or `block` when `failClosed` is enabled).

---

## 4. Canonical Telemetry Rules

### 4.1 Deterministic JA4H Header Fingerprint
Given `method` and an ordered list of `[header_name, header_value]` pairs:
1. `m`: lowercase `method`, first 2 ASCII chars, right-padded with `'x'` to length 2 (default `"ge"`).
2. Scan headers in order:
   - Lowercase & trim header name. Skip empty names.
   - If `cookie`, set `has_cookie = true` and omit from ordered list.
   - If `referer`, set `has_referer = true` and omit from ordered list.
   - If `accept-language`, strip non-`[a-z]` from lowercase value; if length ≥ 2, take first 4 chars right-padded with `'0'` as `lang` (default `"0000"`).
   - Append remaining header names to `ordered`.
3. `count`: `min(99, len(ordered))`, zero-padded to 2 digits (`%02d`).
4. `order_hash`: first 12 lowercase hex chars of `SHA-256(ordered.join(","))`.
5. Output: `"{m}11{'c' if has_cookie else 'n'}{'r' if has_referer else 'n'}{count}{lang}_{order_hash}"`.

### 4.2 Client IP Extraction
- When `trustProxyHeaders` is `false`, ignore proxy headers and use the direct socket peer IP.
- When `trustProxyHeaders` is `true`, check `CF-Connecting-IP`, then `X-Real-IP`, then scan `X-Forwarded-For` from **right to left** returning the rightmost valid IPv4/IPv6 literal (rejecting `%` zone suffixes and values > 45 chars).

### 4.3 Method-Override Hardening
- If the HTTP method is safe (`GET`, `HEAD`, `OPTIONS`) and an override header (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) specifies an unsafe method, forward the unsafe method.
- NEVER downgrade an unsafe method (`POST`, `PUT`, `PATCH`, `DELETE`) into a safe read method.

### 4.4 Path Sanitization & UTF-8 Truncation
- Strip `?` query and `#` fragment suffixes, remove ASCII control chars (`0x00..0x1F`, `0x7F`), ensure leading `/` and truncate at **512 UTF-8 bytes** without splitting multi-byte code points.
- Truncate `userAgent` (256 B), `secChUa` (256 B), `ja4h` (64 B), `canaryToken` (128 B) and `probeSample` (1,024 B) on UTF-8 character boundaries.

### 4.5 Privacy Guarantee
Transient fields (`userAgent`, `secChUa` and `probeSample`) are inspected strictly in volatile RAM by the Klarion Guard gateway and are **never** written to disk or PostgreSQL.

---

## 5. HTTP Enforcement Semantics

Every intercepted response (`throttle`, `block` or `decoy`) MUST include:
- `Cache-Control: private, no-store`
- `X-Content-Type-Options: nosniff`
- `X-Robots-Tag: noindex, nofollow`
- `Retry-After: <wait>` whenever `decision.wait > 0`
- Empty response body when the effective HTTP method is `HEAD`.

| `decision.action` | Status | Extra Headers | Body |
| :--- | :--- | :--- | :--- |
| `allow` | Pass through | None | Invoke origin handler |
| `throttle` | `429` | `Content-Type: application/json` | `{"error":"Request budget exhausted"}` |
| `block` (`reason == "step-up-required"`) | `401` | `WWW-Authenticate: Klarion-StepUp` | `{"error":"step_up_required"}` |
| `block` (all other reasons) | `403` | `Content-Type: application/json` | `{"error":"Temporarily restricted"}` |
| `decoy` | `200` | `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; sandbox` | `text/plain; charset=utf-8` if `payload` is a JSON string, else `application/json` |
