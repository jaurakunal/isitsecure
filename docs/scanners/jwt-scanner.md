# JWT Scanner

**Type:** DAST (Special) | **Severity:** Info to Critical | **Category:** Auth Weakness

## What It Does

Tests JWT (JSON Web Token) implementations for six vulnerability classes (the forgery tests need a captured session JWT; the token-in-URL check does not):

1. **Missing Claims** — Checks if the token lacks `exp` (expiration), `iat` (issued at), or `iss` (issuer). Tokens without expiration are valid forever. A missing `exp` is reported on its own (High, confidence 0.75); any missing `iat`/`iss` are bundled into one Low finding (0.60).

2. **Algorithm None Bypass** — Forges a new JWT with `"alg": "none"` and no signature, then sends it. If the server accepts it (and treats it differently from a garbage-token negative control), any user can forge tokens without knowing the secret.

3. **Weak Secret Signing** — Tests 14 common secrets (`""`, `"secret"`, `"password"`, `"123456"`, `"your-256-bit-secret"`, etc.) by signing a forged token and sending it. If accepted, the secret can be brute-forced.

4. **RS256 Key Confusion** — If the server uses RSA (RS256), attempts to use the RSA public key as an HMAC secret (HS256). The key is fetched only from `/.well-known/jwks.json`; a reachable JWKS (valid JSON with a `keys` array) is itself reported as an Info finding (0.50). The HMAC secret is the SubjectPublicKeyInfo PEM built from the JWK's `n`/`e` (also tried PEM-stripped and DER), which is what a confusable `jwt.verify(token, publicKeyPEM)` server uses; EC keys are skipped. This exploits libraries that don't enforce algorithm restrictions.

5. **Token in URL** — Matches the discovered endpoint URLs (extracted from the JavaScript bundles) against `[?&](token|access_token|jwt|auth)=x.y.z`, i.e. JWT-shaped values passed as URL parameters (logged by proxies, cached by browsers).

6. **Claim Manipulation** — When the captured token uses HS256/384/512 and the original token is accepted (2xx baseline), re-signs it with an empty secret after setting `role`/`is_admin`/`admin`/`user_role` to admin values (escalation) or swapping `sub`/`user_id`/`uid`/`email` for a zero UUID (identity swap). A forged token accepted (see below) is Critical (0.90).

**Which header carries the token.** The forged token is sent in the request header that carries the session's JWT. For most apps that is `Authorization: Bearer <jwt>`. An app that sends its session JWT in a header of its own (for example `X-Session-Auth: <jwt>`) is tested in that header instead: any header of the logged-in session whose value has the shape of a JWT, with or without a `Bearer ` scheme, is a carrier (cookies are not parsed, and at most 3 headers are tested, the session's own token first). The session's other headers (an `apikey`, cookies) are sent unchanged on every control and forged request, so a backend that needs them alongside the token can be tested. A finding from a header other than `Authorization` says which header was used.

**Forgery tests that could not be assessed.** The four forgery tests can only prove something on an endpoint where the token matters: the real token is accepted, and a garbage token, a bad signature or a missing token is rejected or answered differently. When that is not true for any tested header, the scanner reports one Info finding, "JWT forgery tests could not be assessed" (0.50), with the reason per header: the endpoint answers the same with a valid, an invalid or no token (a public route, or a backend that reads its token from somewhere the scan did not capture), the captured token itself was rejected, or the control requests failed. This is not a vulnerability and not a clean result; before this finding existed such a scan simply reported nothing.

**Negative control.** Before each forgery test the scanner sends the same request with a clearly invalid token (`invalid.invalid.invalid`) and with the real token (plus two more controls, see "Three controls" below). The rule below applies to each control. A forged 2xx is reported only if the garbage control was rejected (non-2xx), or, when the control was also 2xx, the forged response body equals the real-token body and differs from the control body. A public endpoint or SPA that answers 2xx to any token therefore yields no forgery findings. Severities are unchanged for sound findings; evidence includes the control status. The control requests are made once per scan and shared by all four forgery tests. If a control request fails (timeout, reset), the test is not aborted: a forged 2xx is still reported, but confidence is reduced by 0.2 and the evidence says no negative control could be obtained.

**Three controls, not one.** Besides the garbage token, the scanner also sends the real token with its signature replaced (well-formed but unverifiable) and a request without the token header (for most apps, no `Authorization` header at all). A forged token is reported only if it beats **every** control obtained: each must be rejected (non-2xx) or, if accepted, return a body that differs from the forged/real-token body. A server that ignores the signature, or a public route that answers anonymous callers, is a soft-200 and yields no forgery finding.

**Target-health stop rule.** The scanner's HTTP client shares a per-scan `TargetHealth` (`engine/shared/target_health.py`). After `UNRESPONSIVE_STREAK` (3) consecutive transport failures (any `httpx.TransportError`: timeouts, connection errors, resets; an HTTP 5xx counts as an answer) to a host, further requests to it are not sent (one liveness probe every 15 s detects recovery). If the controls themselves could not be sent because the target went unresponsive, the forgery tests are skipped (no verdict without controls). This never aborts the scan: the affected probes simply end, and the count of suppressed requests is logged and shown in scan progress. Other `RateLimitedClient` users can opt in by passing `health=`.

**Known limit.** A public or optional-auth endpoint whose body is dynamic (timestamps, nonces, request ids) can hide a real bypass: when the garbage-token control also returns 2xx, the forged and real-token bodies can differ for reasons unrelated to the token, so the body-equality rule suppresses the finding. Point the scanner at a strictly authenticated endpoint (one that returns 401/403 to a garbage token) for reliable results.

## Why It Matters

JWTs are the authentication foundation of most modern web apps. If the JWT implementation is broken:

- **Forge tokens as any user** — alg:none or weak secrets let attackers create valid tokens for any user ID, including admins
- **Permanent access** — tokens without expiration never expire, so a stolen token works forever
- **Undetectable impersonation** — forged tokens are indistinguishable from real ones

## Real-World Breaches

**Auth0 / jsonwebtoken CVE-2015-9235 (2015)** — The `jsonwebtoken` npm library (millions of downloads) accepted `alg: "none"` by default, allowing complete authentication bypass in any app using the library without explicit algorithm restriction.

**Palo Alto Networks CVE-2020-2021 (2020)** — Improper SAML/JWT signature validation in PAN-OS allowed authentication bypass when the "Validate Identity Provider Certificate" option was disabled.

## What Vulnerable Code Looks Like

```typescript
// BAD: No algorithm restriction — accepts alg:none
const payload = jwt.verify(token, SECRET)

// BAD: Weak secret
const JWT_SECRET = "secret"
const token = jwt.sign(payload, JWT_SECRET)

// BAD: No expiration
const token = jwt.sign({ userId: "123", role: "admin" }, SECRET)
// Missing: expiresIn option
```

## How to Fix

```typescript
// GOOD: Restrict algorithms explicitly
const payload = jwt.verify(token, SECRET, { algorithms: ["HS256"] })

// GOOD: Strong random secret (256+ bits)
const JWT_SECRET = crypto.randomBytes(64).toString("hex")

// GOOD: Set expiration
const token = jwt.sign(payload, SECRET, { expiresIn: "1h" })

// GOOD: Use asymmetric keys (RSA) for production
const token = jwt.sign(payload, PRIVATE_KEY, { algorithm: "RS256", expiresIn: "1h" })
const decoded = jwt.verify(token, PUBLIC_KEY, { algorithms: ["RS256"] })
```
