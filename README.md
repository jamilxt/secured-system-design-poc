# Secured System Design POC (Spring Boot 4 + Java 25 LTS + Nginx + PQC)

> **For learning, on your own computer only.** The Attack Lab contains deliberately broken code. Never run the `lab`
> profile on a server, and never try these attacks on a system that is not yours.

## Start here

You need **Java 25** ([download](https://adoptium.net/temurin/releases/?version=25)). Maven is not needed: `mvnw` fetches it on the first run.

```bash
git clone https://github.com/jamilxt/secured-system-design-poc
cd secured-system-design-poc
./mvnw spring-boot:run -Dspring-boot.run.profiles=lab
```

On Windows, use `mvnw.cmd` instead of `./mvnw` (in PowerShell: `.\mvnw.cmd spring-boot:run "-Dspring-boot.run.profiles=lab"`).

Then open **<http://localhost:8080/lab/index.html>**. You attack a broken version of the app, add the layer that stops
the attack, and attack it again. There are 15 attacks and 6 layers. Press `Ctrl+C` in the terminal to stop the app.

### Video series: Secure System Design (Bangla)

| Episode | Attack | Try it in the lab | Layer |
| :--- | :--- | :--- | :--- |
| [0](https://www.youtube.com/shorts/pitKGTNZ3WA) | [Meet the app and its 7 APIs](https://www.youtube.com/shorts/pitKGTNZ3WA) | the opening screen | |
| 1 | No login: a stranger reads every note | No login | Login |

More episodes follow, one attack at a time. By [jamilxt](https://github.com/jamilxt): Learn, Build & Share.

## What this project is

A step-by-step Git history demonstrating how to transform an **intentionally vulnerable REST API behind Nginx** into a **defense-in-depth, Post-Quantum secured system** using **Spring Boot 4.0.11**, **Spring Security 7**, and **Java 25 LTS** native Post-Quantum Cryptography (**FIPS 203 `ML-KEM-768`** & **FIPS 204 `ML-DSA-65`**).

## Target Defense-in-Depth Architecture

```mermaid
flowchart LR
    Client["Client"] -->|"HTTPS TLS 1.3 (X25519MLKEM768)"| Nginx["Nginx Edge Proxy<br/>HSTS • Rate Limits • Header Hygiene<br/>Blocks /actuator • Drops HTTP->HTTPS"]
    Nginx -->|"Internal Docker Network (backend)<br/>No Host Port Exposed"| App["Spring Boot 4 + Java 25 LTS<br/>Non-Root • Read-Only FS • Cap Drop ALL"]
    subgraph AppLayers["Application Security Layers"]
        direction TB
        Auth["Spring Security 7<br/>Stateless RS256 JWT • RBAC • CORS"]
        API["Controller & Validation<br/>Record DTOs • BOLA/IDOR Ownership • RFC 7807"]
        PQC["Java 25 Native PQC<br/>ML-KEM-768 + AES-256-GCM (At Rest)<br/>ML-DSA-65 Signatures (Tamper Detection)"]
    end
    App --> AppLayers
    PQC --> DB[("H2 / SQL DB<br/>Parameterized JPA Queries<br/>Ciphertext + Signatures Only")]
```

## Step-by-Step Commit Progression

Inspect any stage with `git show <commit>` or `git checkout <commit>`:

| Stage | Commit | Focus | Key Threats Mitigated |
| :--- | :--- | :--- | :--- |
| **1** | `feat: bootstrap vulnerable Spring Boot 4 API behind insecure Nginx` | Intentionally vulnerable baseline | Documents SQLi, Mass Assignment, BOLA/IDOR, plaintext HTTP, root container, exposed Actuator |
| **2** | `security(infra): harden Dockerfile, docker-compose network isolation, and Nginx reverse proxy` | Server, Container & Edge Layer | Direct backend bypass, container breakout, MITM, Slowloris/DoS, header spoofing, edge `/actuator` exposure |
| **3** | `security(api): fix SQL injection, mass assignment, validation, error leakage, and actuator` | API & Data Validation Layer | SQL Injection (OWASP A03), Mass Assignment (API3), info leakage via stack traces, `/actuator/env` exposure |
| **4** | `security(auth): add Spring Security 7 stateless JWT auth, RBAC, and BOLA/IDOR protection` | Authentication & Authorization Layer | Unauthenticated access (API2), cross-user IDOR/BOLA (API1), privilege escalation (API5), username enumeration |
| **5** | `security(pqc): add Java 25 native ML-KEM-768, ML-DSA-65, and hybrid PQC TLS 1.3` | Post-Quantum Cryptography Layer | "Harvest Now, Decrypt Later" (HNDL) quantum decryption, quantum signature forgery, silent DB tampering |
| **6** | `docs: add architecture guide and attack-vs-defense security walkthrough` | Documentation | Complete reasoning, exploit payloads, and verification guide |
| **7** | `feat(ui): add interactive Security Lab & Post-Quantum X-Ray dashboard` | Interactive Visualization | Live defense-in-depth pipeline, 1-click Red Team attack simulator, and ML-KEM/ML-DSA X-Ray inspector |
| **8** | `security(auth): add JWT revocation, logout, and refresh token rotation with reuse detection` | Token Lifecycle Layer | Stolen JWT persistence after logout, refresh token replay & theft (RFC 9700) |
| **9** | `security(auth): add per-user login rate limiting, account lockout, and RFC 6238 TOTP step-up MFA` | Brute-Force & MFA Layer | Distributed IP-rotating credential stuffing, unauthorized bulk secret export |
| **10** | `security(api): enforce bounded pagination and resource consumption caps (OWASP API4)` | Resource Protection Layer | Unbounded `GET` CPU/memory exhaustion during PQC decryption & verification |
| **11** | `security(api): add Idempotency-Key replay protection on write endpoints` | Write Safety Layer | Duplicate side effects from network retries or replayed `POST` requests |
| **12** | `security(ssrf): add hardened outbound URL validator and webhook registration (OWASP API7)` | Outbound Egress Layer | SSRF to cloud metadata (`169.254.169.254`), RFC 1918/IPv6 ULA networks, DNS rebinding |
| **13** | `security(ops): add PII/secret log scrubbing, CRLF neutralization, and supply-chain CI scanning` | Observability & Supply Chain | Secret/JWT leakage in logs, CRLF log injection (CWE-117), unpatched CVEs (Trivy + SBOM + Dependabot) |
| **14** | `fix(...)` commits following the UI redesign | Review follow-up | Nginx startup with hybrid PQC TLS, 4xx instead of 500 for bad input, signatures covering every column, tampered rows flagged in lists, simulator verdicts based on real responses |

For the full **why we did each control + how each vulnerability is attacked**, see [`SECURITY_JOURNEY.md`](./SECURITY_JOURNEY.md).

---

## Attack Lab: watch every attack hit a broken and a fixed version

Start it as shown in [Start here](#start-here). Each of the 15 attacks is sent for real, first to a deliberately
broken endpoint and then to the secured API. Press `1` to attack the broken version, `2` to attack the fixed one, and
the arrow keys to move between attacks. The scorecard runs them all.

The broken code exists only with the `lab` profile, uses its own fake database, and refuses to start unless the app
listens on `127.0.0.1`. Never enable this profile on a server.

---

## Other ways to run it

### 1. Run the Full Test Suite (Java 25 LTS)
```bash
java -version   # must say 25; if not, point JAVA_HOME to your JDK 25
./mvnw test
```

### 2. Run Locally & Open the Interactive Security Lab
```bash
./mvnw spring-boot:run
```
Then open **`http://localhost:8080/`** in your browser to use the **Live Defense-in-Depth Pipeline**, **Attack Simulator**, and **Post-Quantum X-Ray**!

### 3. Run Full Stack with Hardened Nginx + Docker
```bash
./scripts/generate-dev-certs.sh
docker compose up --build
```
Then open **`https://localhost/`** (accept the local self-signed dev cert).

### 4. Try the Secured API (curl walkthrough)
```bash
# 1. Unauthenticated request -> 401 Unauthorized
curl -sk https://localhost/api/notes

# 2. Authenticate as alice -> receive short-lived RS256 JWT
TOKEN=$(curl -sk -X POST https://localhost/api/auth/token \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"AliceStrongPass!2026"}' | jq -r .accessToken)

# 3. Create a note (encrypted at rest with ML-KEM-768+AES-256-GCM & signed with ML-DSA-65)
curl -sk -X POST https://localhost/api/notes \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"title":"Prod DB Key","secretContent":"pg-secret-2026"}'

# 4. List Alice's notes (only Alice's records, decrypted & signature-verified)
curl -sk https://localhost/api/notes -H "Authorization: Bearer $TOKEN"

# 5. Inspect PQC public keys (ML-KEM-768 & ML-DSA-65)
curl -sk https://localhost/api/pqc/public-keys -H "Authorization: Bearer $TOKEN"

# 6. Paginated list (bounded to max 50 items per page; size=51 returns 400)
curl -sk "https://localhost/api/notes?page=0&size=10" -H "Authorization: Bearer $TOKEN" -i

# 7. Idempotent write (safe to retry with the same Idempotency-Key; different payload -> 409)
curl -sk -X POST https://localhost/api/notes \
  -H "Authorization: Bearer $TOKEN" \
  -H "Idempotency-Key: create-note-001" \
  -H "Content-Type: application/json" \
  -d '{"title":"Idempotent Note","secretContent":"only-created-once"}'

# 8. SSRF-hardened webhook validation (169.254.169.254 / 127.0.0.1 / http:// -> 400 Blocked)
curl -sk -X POST https://localhost/api/webhooks/validate \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"targetUrl":"http://169.254.169.254/latest/meta-data/","eventType":"note.created"}'

# 9. Logout (immediately revokes JWT jti and refresh-token family -> subsequent calls return 401)
curl -sk -X POST https://localhost/api/auth/logout -H "Authorization: Bearer $TOKEN"
```

### Demo Credentials (POC Only)
| Username | Password | Roles |
| :--- | :--- | :--- |
| `alice` | `AliceStrongPass!2026` | `USER` |
| `bob` | `BobStrongPass!2026` | `USER` |
| `admin` | `AdminStrongPass!2026` | `ADMIN`, `USER` |

## Licence

[MIT](./LICENSE)
