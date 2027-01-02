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

![Attack Lab, password guessing. Before: the robot finds the password on try 7. After: it is locked out on try 6.](docs/images/lab-guess.png)

| Meet the app first | Attack the search box |
| :---: | :---: |
| ![Attack Lab opening screen with the app and its 7 APIs](docs/images/lab-start.png) | ![SQL injection in the Attack Lab. Before: everyone's secrets come out. After: no notes match.](docs/images/lab-sqli.png) |

### Video series: Secure System Design (Bangla)

| Episode | Attack | Try it in the lab | Layer |
| :--- | :--- | :--- | :--- |
| [0](https://www.youtube.com/shorts/pitKGTNZ3WA) | [Meet the app and its 7 APIs](https://www.youtube.com/shorts/pitKGTNZ3WA) | the opening screen | |
| [1](https://www.youtube.com/shorts/P9gnUKfVJp8) | [No login: a stranger reads every note](https://www.youtube.com/shorts/P9gnUKfVJp8) | No login | Login |
| [2](https://www.youtube.com/shorts/rh6kGdF5Vjo) | [Password guessing: a robot gets in on try 7](https://www.youtube.com/shorts/rh6kGdF5Vjo) | Password guessing | Login |
| [3](https://www.youtube.com/shorts/Oed3_2B1loc) | [Stolen token: logged out, but the account stays open](https://www.youtube.com/shorts/Oed3_2B1loc) | Stolen login | Login |
| [4](https://www.youtube.com/shorts/K4IYqHNvZyI) | [Change the number: Alice opens Bob's note](https://www.youtube.com/shorts/K4IYqHNvZyI) | Change the number | Ownership |

More episodes follow, one attack at a time. By [jamilxt](https://github.com/jamilxt): Learn, Build & Share.

## What this project is

A step-by-step Git history demonstrating how to transform an **intentionally vulnerable REST API behind Nginx** into a **defense-in-depth system with post-quantum encryption and signatures** using **Spring Boot 4.2.1**, **Spring Security 7**, and **Java 25 LTS** native Post-Quantum Cryptography (**FIPS 203 `ML-KEM-768`** & **FIPS 204 `ML-DSA-65`**).

**What is post-quantum here, and what is not:** the stored secrets, the row signatures and the HTTPS key exchange are.
The login tokens (RS256) and the HTTPS certificate (ECDSA) still use classical signatures. A quantum computer could forge
those one day, but recording them today does not help an attacker later.

## Target Defense-in-Depth Architecture

```mermaid
flowchart LR
    Client["Client"] -->|"HTTPS TLS 1.3 (X25519MLKEM768)"| Nginx["Nginx Edge Proxy<br/>HSTS • Rate Limits • Header Hygiene<br/>Blocks /actuator • Redirects HTTP to HTTPS"]
    Nginx -->|"Internal Docker Network (backend)<br/>No Host Port Exposed"| App["Spring Boot 4 + Java 25 LTS<br/>Non-Root • Read-Only FS • Cap Drop ALL"]
    subgraph AppLayers["Application Security Layers"]
        direction TB
        Auth["Spring Security 7<br/>Stateless RS256 JWT • RBAC • CORS"]
        API["Controller & Validation<br/>Record DTOs • BOLA/IDOR Ownership • RFC 9457"]
        PQC["Java 25 Native PQC<br/>ML-KEM-768 + AES-256-GCM (At Rest)<br/>ML-DSA-65 Signatures (Tamper Detection)"]
    end
    App --> AppLayers
    PQC --> DB[("H2 / SQL DB<br/>Parameterized JPA Queries<br/>Ciphertext + Signatures Only")]
```

## Step-by-Step Commit Progression

Inspect any stage with `git show <commit>` or `git checkout <commit>`, for example `git show 0f04309`. The commit titles
keep the labels they were written with; the last column uses the current **OWASP Top 10:2025**.

| Stage | Commit | Focus | Key Threats Mitigated |
| :--- | :--- | :--- | :--- |
| **1** | [`7a8b7ab`](https://github.com/jamilxt/secured-system-design-poc/commit/7a8b7ab) `feat: bootstrap vulnerable Spring Boot 4 API behind insecure Nginx` | Intentionally vulnerable baseline | Documents SQLi, Mass Assignment, BOLA/IDOR, plaintext HTTP, root container, exposed Actuator |
| **2** | [`0f04309`](https://github.com/jamilxt/secured-system-design-poc/commit/0f04309) `security(infra): harden Dockerfile, docker-compose network isolation, and Nginx reverse proxy` | Server, Container & Edge Layer | Direct backend bypass, container breakout, MITM, Slowloris/DoS, header spoofing, edge `/actuator` exposure |
| **3** | [`edd0857`](https://github.com/jamilxt/secured-system-design-poc/commit/edd0857) `security(api): fix SQL injection, mass assignment, validation, error leakage, and actuator` | API & Data Validation Layer | SQL Injection (A05), Mass Assignment (A08), info leakage via stack traces (A10), `/actuator/env` exposure |
| **4** | [`64a9a0c`](https://github.com/jamilxt/secured-system-design-poc/commit/64a9a0c) `security(auth): add Spring Security 7 stateless JWT auth, RBAC, and BOLA/IDOR protection` | Authentication & Authorization Layer | Unauthenticated access (A07), cross-user IDOR/BOLA (A01), privilege escalation (A01), username enumeration |
| **5** | [`72c7453`](https://github.com/jamilxt/secured-system-design-poc/commit/72c7453) `security(pqc): add Java 25 native ML-KEM-768, ML-DSA-65, and hybrid PQC TLS 1.3` | Post-Quantum Cryptography Layer | "Harvest Now, Decrypt Later" (HNDL) quantum decryption, quantum signature forgery, silent DB tampering |
| **6** | [`f4c7d63`](https://github.com/jamilxt/secured-system-design-poc/commit/f4c7d63) `docs: add architecture guide and attack-vs-defense security walkthrough` | Documentation | Complete reasoning, exploit payloads, and verification guide |
| **7** | [`0b57146`](https://github.com/jamilxt/secured-system-design-poc/commit/0b57146) `feat(ui): add interactive Security Lab & Post-Quantum X-Ray dashboard` | Interactive Visualization | Live defense-in-depth pipeline, 1-click Red Team attack simulator, and ML-KEM/ML-DSA X-Ray inspector |
| **8** | [`d795172`](https://github.com/jamilxt/secured-system-design-poc/commit/d795172) `security(auth): add JWT revocation, logout, and refresh token rotation with reuse detection` | Token Lifecycle Layer | Stolen JWT persistence after logout, refresh token replay & theft (A07, RFC 9700) |
| **9** | [`9445ac9`](https://github.com/jamilxt/secured-system-design-poc/commit/9445ac9) `security(auth): add per-user login rate limiting, account lockout, and RFC 6238 TOTP step-up MFA` | Brute-Force & MFA Layer | Distributed IP-rotating credential stuffing (A07), unauthorized bulk secret export |
| **10** | [`ced463c`](https://github.com/jamilxt/secured-system-design-poc/commit/ced463c) `security(api): enforce bounded pagination and resource consumption caps (OWASP API4)` | Resource Protection Layer | Unbounded `GET` CPU/memory exhaustion (CWE-770) during PQC decryption & verification |
| **11** | [`475425f`](https://github.com/jamilxt/secured-system-design-poc/commit/475425f) `security(api): add Idempotency-Key replay protection on write endpoints` | Write Safety Layer | Duplicate side effects from network retries or replayed `POST` requests |
| **12** | [`11a8935`](https://github.com/jamilxt/secured-system-design-poc/commit/11a8935) `security(ssrf): add hardened outbound URL validator and webhook registration (OWASP API7)` | Outbound Egress Layer | SSRF (A01) to cloud metadata (`169.254.169.254`) and private or other non-public networks |
| **13** | [`88242b7`](https://github.com/jamilxt/secured-system-design-poc/commit/88242b7) `security(ops): add PII/secret log scrubbing, CRLF neutralization, and supply-chain CI scanning` | Observability & Supply Chain | Secret/JWT leakage in logs and CRLF log injection (A09), unpatched CVEs (A03: Trivy + SBOM + Dependabot) |
| **14** | `fix(...)` commits following the UI redesign | Review follow-up | Nginx startup with hybrid PQC TLS, 4xx instead of 500 for bad input, signatures covering every column, tampered rows flagged in lists, simulator verdicts based on real responses |
| **15** | `fix(audit)` commits | Full re-check | Parallel password guesses, access tokens that survived logout, guessable phone codes, gaps in the log filter, end-of-life Nginx 1.28, a stack that did not start on Linux |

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

![Vault Security Console: one note as its owner sees it, next to the encrypted and signed database row](docs/images/console-xray.png)

### 3. Run Full Stack with Hardened Nginx + Docker
```bash
./scripts/generate-dev-certs.sh
docker compose up --build --detach --wait
./scripts/check-stack.sh
```
Then open **`https://localhost/`** (accept the local self-signed dev cert). `check-stack.sh` attacks the running stack and
checks that Nginx does what this page says. Stop everything with `docker compose down`.

### 4. Try the Secured API (curl walkthrough)
This uses the Docker stack from step 3, and `jq`.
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
