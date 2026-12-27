# Security Journey: Attack Vectors, Reasoning & Defense-in-Depth

This document explains **how each vulnerability in Commit 1 could be exploited**, **why each mitigation was chosen**, and **how the layers reinforce one another**.

Categories are from the [OWASP Top 10:2025](https://top10.owasp.org/2025/). CWE numbers name the exact weakness.

---

## Stage 1 → Stage 2: Infrastructure, Container & Nginx Hardening

### 1. Direct Backend Bypass (`ports: "8080:8080"` & `server.address: 0.0.0.0`)
* **How it's attacked:** An attacker port-scans the server, finds port `8080` open, and sends requests directly to Spring Boot—completely bypassing Nginx's TLS, rate limiting, and `/actuator` block.
* **Why our fix works:** `docker-compose.yml` removes host port mapping for `app` and puts it on an `internal: true` Docker network (`backend`). Locally, `application.yml` defaults `server.address` to `127.0.0.1`.

### 2. Container Breakout & Root Execution
* **How it's attacked:** If an RCE vulnerability is ever found in a library, running as `root` on a writable filesystem lets the attacker install persistence tools, modify binaries, or attempt container escape.
* **Why our fix works:** Multi-stage `Dockerfile` ships only the JRE (`eclipse-temurin:25-jre-alpine`, no compiler/Maven), runs as non-root `appuser`, mounts the root filesystem `read_only: true`, mounts `/tmp` as `noexec,nosuid,nodev`, drops all Linux capabilities (`cap_drop: ALL`), limits the number of processes, and sets `no-new-privileges:true`.

### 3. Plaintext HTTP, Downgrades, Brute Force & Header Spoofing
* **How it's attacked:**
  * Plain HTTP lets any on-path attacker sniff JWTs/passwords (MITM).
  * No rate limits let attackers credential-stuff `/api/auth/token` or exhaust Tomcat threads via Slowloris / 500 MB POST payloads.
  * Trusting client-supplied `X-Forwarded-For` lets attackers rotate fake IPs to bypass rate limits.
* **Why our fix works:**
  * `nginx.conf` forces `301` HTTP→HTTPS, TLS 1.3 / strong TLS 1.2, and `Strict-Transport-Security` (HSTS).
  * `limit_req_zone` throttles general API (`10r/s`) and auth (`2r/s`) separately; `limit_conn` caps concurrent connections; `client_max_body_size 1m` and `10s` timeouts cut off clients that never finish their headers. Nginx also reads the whole body before it calls the app, so a client that sends the body one byte at a time holds an Nginx connection (at most 20 per IP) and not a Tomcat thread.
  * Nginx overwrites `X-Forwarded-For` with `$remote_addr` and `server_tokens off` hides version fingerprinting.
  * `/actuator` is blocked with `404` at the edge (first line of defense).

---

## Stage 2 → Stage 3: API & Data Layer Hardening

### 4. SQL Injection (A05:2025, CWE-89)
* **How it's attacked:** In Commit 1, `/api/notes/search` concatenated user input directly into SQL:
  ```
  GET /api/notes/search?q=' OR '1'='1
  ```
  This turned `WHERE title LIKE '%...%'` into a tautology, dumping every user's secrets (including `admin`'s root key).
* **Why our fix works:** Replaced `JdbcTemplate` string concatenation with Spring Data JPA's parameterized query (`findByTitleContainingIgnoreCase`), so user input is always bound as a literal parameter, never executable SQL.

### 5. Mass Assignment (A08:2025, CWE-915)
* **How it's attacked:** In Commit 1, `POST /api/notes` accepted the JPA `@Entity` (`VaultNote`) directly. An attacker could send:
  ```json
  {"owner": "admin", "title": "Pwned", "secretContent": "x", "adminOnly": true}
  ```
  and overwrite privileged fields (`owner`, `adminOnly`, `id`).
* **Why our fix works:** Dedicated `record` DTOs (`CreateNoteRequest`, `NoteResponse`) physically exclude `id`, `owner`, `adminOnly`, and `createdAt`. Combined with Jakarta Bean Validation (`@Valid`, `@NotBlank`, `@Size`, `@Pattern`), malformed or oversized inputs fail fast with `400 Bad Request`.

### 6. Verbose Error Leakage & Actuator Exposure (A10:2025, CWE-209 / A02:2025)
* **How it's attacked:** Stack traces and messages like `"VaultNote not found in DB table vault_notes"` reveal database schema, framework versions, and code paths. Exposing `/actuator/env` or `/actuator/heapdump` leaks environment secrets and JVM memory.
* **Why our fix works:** `include-stacktrace: never`, `GlobalExceptionHandler` returns sanitized RFC 9457 `ProblemDetail` payloads (logging full exceptions server-side only), and Actuator exposes only `/actuator/health` with `show-details: never`.

---

## Stage 3 → Stage 4: Authentication, RBAC & BOLA/IDOR (Spring Security 7)

### 7. Unauthenticated Access & Weak Passwords (A07:2025, CWE-306)
* **How it's attacked:** Without authentication, anyone who reaches the API reads/deletes all data. If passwords are stored weakly (MD5/SHA-256), common passwords in a leaked DB can be cracked offline very quickly.
* **Why our fix works:** Deny-by-default `SecurityFilterChain` (`anyRequest().authenticated()`), stateless **RS256 JWTs** with short 15-minute TTL and strict `iss` validation, and **BCrypt (cost 12)** password hashing. Login failures return a generic `"Invalid credentials"` `401` to prevent username enumeration.

### 8. Broken Object Level Authorization / IDOR (A01:2025, CWE-639)
* **How it's attacked:** Even *after* adding authentication, if `GET /api/notes/{id}` calls `repository.findById(id)`, an authenticated user `alice` can simply guess `id=2` and read or delete `bob`'s secrets!
* **Why our fix works:** Every read, search, create, and delete derives the owner strictly from the verified JWT subject (`jwt.getSubject()`) and queries `findByIdAndOwner(id, owner)`. Returning `404` on mismatch prevents attackers from even confirming whether another user's note ID exists.

### 9. Privilege Escalation (A01:2025, CWE-862)
* **How it's attacked:** A regular `ROLE_USER` calls `/api/admin/notes`.
* **Why our fix works:** Dual enforcement via route-level `.requestMatchers("/api/admin/**").hasRole("ADMIN")` AND method-level `@PreAuthorize("hasRole('ADMIN')")`.

---

## Stage 4 → Stage 5: Post-Quantum Cryptography (Java 25 LTS Native)

### 10. "Harvest Now, Decrypt Later" (HNDL) Quantum Threat
* **How it's attacked:** Classical public-key crypto (RSA, ECDH/X25519) could be broken by Shor's algorithm once a Cryptographically Relevant Quantum Computer (CRQC) arrives. Adversaries can record encrypted TLS traffic or steal encrypted DB backups *today* and decrypt them *later*.
* **Why our fix works (Zero Third-Party Crypto Libraries):**
  * **At Rest (`PqcCryptoService`):** Uses Java 25 native **ML-KEM-768 (NIST FIPS 203 / JEP 496)** to encapsulate a fresh 256-bit shared key per secret, then encrypts the secret with **AES-256-GCM** (random 96-bit IV, 128-bit auth tag). Both ML-KEM-768 and AES-256 are quantum-resistant.
  * **In Transit (`nginx.conf`):** Enables **Hybrid Post-Quantum TLS 1.3 (`X25519MLKEM768`)** combining classical `X25519` + `ML-KEM-768`. An attacker must break *both* to compromise the session. This covers client-to-Nginx traffic; Nginx talks to the app over plain HTTP inside the private Docker network. For TLS connections that Java opens itself, JDK 27 added the hybrid group ([JEP 527](https://openjdk.org/jeps/527)), and current JDK 25 updates offer it too (checked on 25.0.5).

### 11. Quantum Signature Forgery & Silent Database Tampering
* **How it's attacked:** A future quantum computer can forge RSA/ECDSA signatures. Additionally, an attacker who gains direct DB write access could modify a stored record or swap ciphertexts between rows.
* **Why our fix works:** Every note's canonical payload (`id|owner|title|adminOnly|createdAt|kemCiphertext|iv|ciphertext`, i.e. every column except the signature) is signed with Java 25 native **ML-DSA-65 (NIST FIPS 204 / JEP 497)** and verified on every read. Any single-byte tampering causes immediate verification failure: reading that note is refused, and lists return it with `integrityVerified: false` and no secret, so one bad row cannot hide the rest.
* **What it does not cover:** a signature shows that a row was changed, not that a row was deleted. And the login tokens (RS256) and the HTTPS certificate (ECDSA) still use classical signatures, which a quantum computer could forge one day. That is not a "harvest now" risk, because a forged signature is only useful once such a computer exists.

---

## Stage 7 → Stage 8: Token Lifecycle, Revocation & Refresh Rotation

### 12. Stolen Stateless JWTs & Refresh Token Replay (A07:2025, CWE-613 / RFC 9700)
* **How it's attacked:** Because stateless JWTs are self-contained, logging out on the client does not stop an attacker who stole the token from calling the API until `exp` passes. Worse, if a long-lived refresh token is stolen, the attacker can silently mint fresh access tokens for days or weeks.
* **Why our fix works:**
  * **Immediate Logout Revocation (`TokenRevocationService` + `RevokedJwtValidator`):** Every access token carries a unique `jti` claim. Calling `POST /api/auth/logout` records the `jti` in an expiring blocklist checked inside `JwtDecoder`, immediately returning `401` on any subsequent use. The validator also checks the login session (`fam`), so older access tokens of the same login stop working too. The blocklist keeps a token two minutes past its `exp`, because the JWT decoder allows 60 seconds of clock difference.
  * **Hashed Opaque Refresh Tokens & Rotation (`RefreshTokenService`):** Refresh tokens use 256-bit CSPRNG entropy and only their **SHA-256 hash** is stored at rest. Each `POST /api/auth/refresh` consumes the old token and issues a new one in the same token family (`fam`).
  * **Reuse Detection:** If an already-rotated refresh token is ever replayed, the service treats the session as compromised and **revokes the entire token family**, including its access tokens. The attacker is out at once, and the real user signs in again.

---

## Stage 8 → Stage 9: Per-User Brute-Force Defense & Step-Up MFA

### 13. Distributed Credential Stuffing & Sensitive Action Hijacking (A07:2025, CWE-307)
* **How it's attacked:** Nginx's `limit_req_zone $binary_remote_addr` stops a single-IP brute-force script, but modern botnets and AI-assisted attacks rotate across thousands of residential IPs while hammering one victim's username. Even if a session JWT is compromised via XSS or a shared workstation, an attacker shouldn't be able to bulk-export every decrypted secret without proving live possession of a second factor.
* **Why our fix works:**
  * **Application-Level Per-User Lockout (`LoginAttemptService`):** Tracks failed logins in a sliding 5-minute window per normalized username and applies **progressive lockout** (15 min → 30 min → 60 min → 2 h), returning `429 Too Many Requests` with a `Retry-After` header. Non-existent usernames are tracked identically to prevent username enumeration. Guesses still being checked count too; otherwise a robot could send 60 guesses at the same moment and have all of them checked before the first failure is recorded. The trade-off: anyone who knows a username can lock it on purpose. Real systems soften this with a CAPTCHA, trusted devices or passkeys.
  * **RFC 6238 TOTP Step-Up MFA (`TotpService`):** High-risk bulk secret export (`POST /api/notes/export`) requires a fresh 6-digit HMAC-SHA1 TOTP code in `X-Step-Up-Code`. Constant-time comparison prevents timing leaks, and tracking the last consumed 30-second time step prevents **TOTP replay** within the same window. Five wrong codes lock the check for 15 minutes, because a robot can try all one million codes.

---

## Stage 9 → Stage 10: Bounded Pagination & Resource Consumption Caps

### 14. Unrestricted Resource Consumption / CPU Exhaustion (CWE-770)
* **How it's attacked:** Even when request body size is capped (`1m`), an unbounded `GET /api/notes` or `GET /api/admin/notes?size=100000` forces the server to load every row into memory—and in this vault, every single row executes **ML-KEM-768 decapsulation + AES-256-GCM decryption + ML-DSA-65 verification**. A few concurrent requests can saturate CPU and OOM the JVM.
* **Why our fix works:** All list and search endpoints (`/api/notes`, `/api/notes/search`, `/api/admin/notes`) enforce validated `@Min(0) @Max(1000000) page` and `@Min(1) @Max(50) size` (default `20`) backed by Spring Data JPA `Pageable`, returning `X-Page`, `X-Page-Size`, `X-Total-Count`, and `X-Total-Pages` headers and rejecting oversized requests fast with `400 Bad Request` before touching the database or PQC crypto.

---

## Stage 10 → Stage 11: Idempotency Keys & Replay Protection

### 15. Duplicate Writes & Retried/Replayed Mutations
* **How it's attacked:** Mobile networks drop responses, proxies retry `POST` requests, or attackers replay a captured write request—causing duplicate transfers, orders, or vault records.
* **Why our fix works (`IdempotencyService`):** `POST /api/notes` supports an `Idempotency-Key` header scoped strictly per authenticated owner (`owner:key`, preventing cross-user probing). We store a **SHA-256 fingerprint** of the canonical request payload alongside the cached response with a 24-hour TTL and a lock, so retries that arrive together run once:
  * Same key + **same payload** → returns the original note with `Idempotency-Replayed: true` and zero duplicate DB rows.
  * Same key + **different payload** → fails fast with `409 Conflict`.

---

## Stage 11 → Stage 12: Server-Side Request Forgery (SSRF) Defense

### 16. Cloud Metadata & Internal Network Pivoting (A01:2025, CWE-918)
* **How it's attacked:** Whenever an API accepts a user-supplied URL (webhooks, avatars, document fetchers), an attacker submits `http://169.254.169.254/latest/meta-data/` (AWS/GCP/Azure IAM credentials), `https://127.0.0.1/`, internal RFC 1918 hosts (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), or uses **DNS rebinding / HTTP 302 redirects** to bypass naive string checks.
* **Why our fix works (`SsrfSafeUrlValidator` + `WebhookController`):** Enforces six layered checks on `POST /api/webhooks/validate`:
  1. `https://` scheme only.
  2. No embedded credentials (`user:pass@host`).
  3. Standard port `443` only.
  4. Exact match against a configured host allowlist (`vault.ssrf.allowed-hosts`).
  5. **Post-DNS IP validation** resolving all A/AAAA records and blocking loopback, RFC 1918, CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), multicast, IPv6 ULA (`fc00::/7`), and IPv6 forms that hide an IPv4 address inside (IPv4-mapped, NAT64, 6to4).
  6. An `HttpClient` for the call itself, with `Redirect.NEVER` and a tight 3-second connect timeout.
* **What is still up to you:** this POC only validates the address and never sends the webhook. Code that does must connect to the IP that was checked. A normal client looks the name up a second time, and with **DNS rebinding** the attacker answers that second lookup with an internal IP.

---

## Stage 12 → Stage 13: Log Scrubbing & Supply-Chain Security

### 17. Credential Leakage in Logs, CRLF Log Injection & Vulnerable Dependencies (A09:2025, CWE-117 / A03:2025)
* **How it's attacked:** Debug logs and exception traces often leak `Authorization: Bearer <jwt>`, passwords, refresh tokens, or TOTP codes into centralized log aggregators. Attackers also inject `\r\n` into usernames or headers to forge fake log lines in SIEMs. Meanwhile, unpatched Maven libraries or base Docker images silently introduce critical CVEs.
* **Why our fix works:**
  * **Automatic Logback Redaction (`LogSanitizer` + `SanitizingMessageConverter` + `logback-spring.xml`):** Every log line passes through `%sanitizedMsg`, masking Bearer tokens, raw JWTs, JSON/key-value secrets, and `X-Step-Up-Code` headers while neutralizing `\r\n` and other control characters. Exception messages go through the same filter (`%sanitizedEx`). A filter like this is a safety net: it only knows the secret formats it was taught, so the first rule is still not to log secrets.
  * **Automated Supply-Chain Hygiene (`.github/dependabot.yml` + `.github/workflows/security-scan.yml`):** Weekly Dependabot PRs across Maven, Docker, and GitHub Actions, plus a CI pipeline that runs the Java 25 test suite, generates a **CycloneDX SBOM**, fails builds on HIGH/CRITICAL **Trivy** findings in the code, the app image and the Nginx image, and starts the whole Docker stack to attack it with `scripts/check-stack.sh`.

---

## Production Checklist Beyond This POC
To take this POC to production, replace the POC's in-memory/ephemeral components with:
1. **External OIDC Identity Provider** (Keycloak, Auth0, Okta, Cognito) instead of `InMemoryUserDetailsManager` and ephemeral RSA keys.
2. **HSM / Cloud KMS** for persisting and rotating `ML-KEM` / `ML-DSA` keypairs (key rotation + envelope key versioning).
3. **PostgreSQL** with least-privilege DB credentials injected from a secret manager (Vault / AWS Secrets Manager / GCP Secret Manager) + TLS to the DB.
4. **Redis or the database** for the in-memory lists (failed logins, revoked tokens, refresh tokens, idempotency keys). They are lost on restart and are not shared between two copies of the app.
5. **Centralized Audit Logging & WAF** (SIEM shipping, alerting on `401`/`403`/`429` spikes, and CI/CD Trivy/Dependabot scanning).
