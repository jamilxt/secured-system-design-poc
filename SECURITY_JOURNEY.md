# Security Journey: Attack Vectors, Reasoning & Defense-in-Depth

This document explains **how each vulnerability in Commit 1 could be exploited**, **why each mitigation was chosen**, and **how the layers reinforce one another**.

---

## Stage 1 → Stage 2: Infrastructure, Container & Nginx Hardening

### 1. Direct Backend Bypass (`ports: "8080:8080"` & `server.address: 0.0.0.0`)
* **How it's attacked:** An attacker port-scans the server, finds port `8080` open, and sends requests directly to Spring Boot—completely bypassing Nginx's TLS, rate limiting, WAF, and `/actuator` block.
* **Why our fix works:** `docker-compose.yml` removes host port mapping for `app` and puts it on an `internal: true` Docker network (`backend`). Locally, `application.yml` defaults `server.address` to `127.0.0.1`.

### 2. Container Breakout & Root Execution
* **How it's attacked:** If an RCE vulnerability is ever found in a library, running as `root` on a writable filesystem lets the attacker install persistence tools, modify binaries, or attempt container escape.
* **Why our fix works:** Multi-stage `Dockerfile` ships only the JRE (`eclipse-temurin:25-jre-alpine`, no compiler/Maven), runs as non-root `appuser`, mounts the root filesystem `read_only: true`, mounts `/tmp` as `noexec,nosuid,nodev`, drops all Linux capabilities (`cap_drop: ALL`), and sets `no-new-privileges:true`.

### 3. Plaintext HTTP, Downgrades, Brute Force & Header Spoofing
* **How it's attacked:**
  * Plain HTTP lets any on-path attacker sniff JWTs/passwords (MITM).
  * No rate limits let attackers credential-stuff `/api/auth/token` or exhaust Tomcat threads via Slowloris / 500 MB POST payloads.
  * Trusting client-supplied `X-Forwarded-For` lets attackers rotate fake IPs to bypass rate limits.
* **Why our fix works:**
  * `nginx.conf` forces `301` HTTP→HTTPS, TLS 1.3 / strong TLS 1.2, and `Strict-Transport-Security` (HSTS).
  * `limit_req_zone` throttles general API (`10r/s`) and auth (`2r/s`) separately; `limit_conn` caps concurrent connections; `client_max_body_size 1m` and `10s` timeouts kill Slowloris.
  * Nginx overwrites `X-Forwarded-For` with `$remote_addr` and `server_tokens off` hides version fingerprinting.
  * `/actuator` is blocked with `404` at the edge (first line of defense).

---

## Stage 2 → Stage 3: API & Data Layer Hardening

### 4. SQL Injection (OWASP A03)
* **How it's attacked:** In Commit 1, `/api/notes/search` concatenated user input directly into SQL:
  ```
  GET /api/notes/search?q=' OR '1'='1
  ```
  This turned `WHERE title LIKE '%...%'` into a tautology, dumping every user's secrets (including `admin`'s root key).
* **Why our fix works:** Replaced `JdbcTemplate` string concatenation with Spring Data JPA's parameterized query (`findByTitleContainingIgnoreCase`), so user input is always bound as a literal parameter, never executable SQL.

### 5. Mass Assignment (OWASP API3)
* **How it's attacked:** In Commit 1, `POST /api/notes` accepted the JPA `@Entity` (`VaultNote`) directly. An attacker could send:
  ```json
  {"owner": "admin", "title": "Pwned", "secretContent": "x", "adminOnly": true}
  ```
  and overwrite privileged fields (`owner`, `adminOnly`, `id`).
* **Why our fix works:** Dedicated Java 25 `record` DTOs (`CreateNoteRequest`, `NoteResponse`) physically exclude `id`, `owner`, `adminOnly`, and `createdAt`. Combined with Jakarta Bean Validation (`@Valid`, `@NotBlank`, `@Size`, `@Pattern`), malformed or oversized inputs fail fast with `400 Bad Request`.

### 6. Verbose Error Leakage & Actuator Exposure
* **How it's attacked:** Stack traces and messages like `"VaultNote not found in DB table vault_notes"` reveal database schema, framework versions, and code paths. Exposing `/actuator/env` or `/actuator/heapdump` leaks environment secrets and JVM memory.
* **Why our fix works:** `include-stacktrace: never`, `GlobalExceptionHandler` returns sanitized RFC 7807 `ProblemDetail` payloads (logging full exceptions server-side only), and Actuator exposes only `/actuator/health` with `show-details: never`.

---

## Stage 3 → Stage 4: Authentication, RBAC & BOLA/IDOR (Spring Security 7)

### 7. Unauthenticated Access & Weak Passwords (OWASP API2)
* **How it's attacked:** Without authentication, anyone who reaches the API reads/deletes all data. If passwords are stored weakly (MD5/SHA-256), a leaked DB can be cracked offline in seconds.
* **Why our fix works:** Deny-by-default `SecurityFilterChain` (`anyRequest().authenticated()`), stateless **RS256 JWTs** with short 15-minute TTL and strict `iss` validation, and **BCrypt (cost 12)** password hashing. Login failures return a generic `"Invalid credentials"` `401` to prevent username enumeration.

### 8. Broken Object Level Authorization / IDOR (OWASP API1)
* **How it's attacked:** Even *after* adding authentication, if `GET /api/notes/{id}` calls `repository.findById(id)`, an authenticated user `alice` can simply guess `id=2` and read or delete `bob`'s secrets!
* **Why our fix works:** Every read, search, create, and delete derives the owner strictly from the verified JWT subject (`jwt.getSubject()`) and queries `findByIdAndOwner(id, owner)`. Returning `404` on mismatch prevents attackers from even confirming whether another user's note ID exists.

### 9. Privilege Escalation (OWASP API5)
* **How it's attacked:** A regular `ROLE_USER` calls `/api/admin/notes`.
* **Why our fix works:** Dual enforcement via route-level `.requestMatchers("/api/admin/**").hasRole("ADMIN")` AND method-level `@PreAuthorize("hasRole('ADMIN')")`.

---

## Stage 4 → Stage 5: Post-Quantum Cryptography (Java 25 LTS Native)

### 10. "Harvest Now, Decrypt Later" (HNDL) Quantum Threat
* **How it's attacked:** Classical public-key crypto (RSA, ECDH/X25519) will be broken by Shor's algorithm once a Cryptographically Relevant Quantum Computer (CRQC) arrives. Adversaries can record encrypted TLS traffic or steal encrypted DB backups *today* and decrypt them *later*.
* **Why our fix works (Zero Third-Party Crypto Libraries):**
  * **At Rest (`PqcCryptoService`):** Uses Java 25 native **ML-KEM-768 (NIST FIPS 203 / JEP 496)** to encapsulate a fresh 256-bit shared key per secret, then encrypts the secret with **AES-256-GCM** (random 96-bit IV, 128-bit auth tag). Both ML-KEM-768 and AES-256 are quantum-resistant.
  * **In Transit (`nginx.conf`):** Enables **Hybrid Post-Quantum TLS 1.3 (`X25519MLKEM768`)** combining classical `X25519` + `ML-KEM-768`. An attacker must break *both* to compromise the session. This covers client-to-Nginx traffic only: JDK 25 has native ML-KEM, but its TLS stack does not offer the hybrid group, so outbound TLS calls from the app would still use classical key exchange.

### 11. Quantum Signature Forgery & Silent Database Tampering
* **How it's attacked:** A future quantum computer can forge RSA/ECDSA signatures. Additionally, an attacker who gains direct DB write access could modify a stored record or swap ciphertexts between rows.
* **Why our fix works:** Every note's canonical payload (`id|owner|title|adminOnly|createdAt|kemCiphertext|iv|ciphertext`, i.e. every column except the signature) is signed with Java 25 native **ML-DSA-65 (NIST FIPS 204 / JEP 497)** and verified on every read. Any single-byte tampering causes immediate verification failure: reading that note is refused, and lists return it with `integrityVerified: false` and no secret, so one bad row cannot hide the rest.

---

## Production Checklist Beyond This POC
To take this POC to production, replace the POC's in-memory/ephemeral components with:
1. **External OIDC Identity Provider** (Keycloak, Auth0, Okta, Cognito) instead of `InMemoryUserDetailsManager` and ephemeral RSA keys.
2. **HSM / Cloud KMS** for persisting and rotating `ML-KEM` / `ML-DSA` keypairs (key rotation + envelope key versioning).
3. **PostgreSQL** with least-privilege DB credentials injected from a secret manager (Vault / AWS Secrets Manager / GCP Secret Manager) + TLS to the DB.
4. **Centralized Audit Logging & WAF** (SIEM shipping, alerting on `401`/`403`/`429` spikes, and CI/CD Trivy/Dependabot scanning).
