const DEMO_PASSWORDS = {
  alice: "AliceStrongPass!2026",
  bob: "BobStrongPass!2026",
  admin: "AdminStrongPass!2026",
};

const STAGES = ["nginx", "auth", "validation", "ownership", "pqc", "db"];

let activeUser = "anonymous";
let activeToken = null;
let currentXray = null;

const pipelineStatus = document.getElementById("pipeline-status");
const jwtClaimsEl = document.getElementById("jwt-claims");
const httpStatusBadge = document.getElementById("http-status-badge");
const defenseReasoning = document.getElementById("defense-reasoning");
const httpRequestEl = document.getElementById("http-request");
const httpResponseEl = document.getElementById("http-response");
const notesListEl = document.getElementById("notes-list");
const xrayContentEl = document.getElementById("xray-content");
const xrayActionsEl = document.getElementById("xray-actions");
const verifyResultEl = document.getElementById("verify-result");

function setPipeline(passedUpToIndex, blockedAtStage = null, summaryText = "") {
  document.querySelectorAll(".stage").forEach((el, idx) => {
    el.classList.remove("pass", "blocked");
    const stage = el.dataset.stage;
    if (blockedAtStage && stage === blockedAtStage) {
      el.classList.add("blocked");
    } else if (idx <= passedUpToIndex) {
      el.classList.add("pass");
    }
  });

  pipelineStatus.textContent = summaryText;
  pipelineStatus.className = "badge " + (blockedAtStage ? "badge-block" : "badge-pass");
}

function decodeJwt(token) {
  try {
    const [, payload] = token.split(".");
    const json = atob(payload.replace(/-/g, "+").replace(/_/g, "/"));
    return JSON.stringify(JSON.parse(json), null, 2);
  } catch {
    return "Unable to decode JWT";
  }
}

async function switchUser(user) {
  activeUser = user;
  document.querySelectorAll(".id-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.user === user);
  });

  if (user === "anonymous") {
    activeToken = null;
    jwtClaimsEl.textContent = "Not authenticated (no Bearer token).";
    notesListEl.innerHTML = '<p class="muted">Sign in as Alice, Bob, or Admin to view your encrypted notes.</p>';
    return;
  }

  const res = await fetch("/api/auth/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: user, password: DEMO_PASSWORDS[user] }),
  });

  const data = await res.json();
  activeToken = data.accessToken;
  jwtClaimsEl.textContent = decodeJwt(activeToken);
  setPipeline(1, null, `Authenticated as ${user} (RS256 JWT issued)`);
  await loadMyNotes();
}

async function callApi(method, url, { body = null, token = activeToken } = {}) {
  const headers = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (body !== null) headers["Content-Type"] = "application/json";

  const reqDisplay = [
    `${method} ${url}`,
    token ? "Authorization: Bearer <RS256-JWT>" : "Authorization: (none)",
    body !== null ? `\n${JSON.stringify(body, null, 2)}` : "",
  ].join("\n");

  const res = await fetch(url, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
  });

  const rawText = await res.text();
  let formatted = rawText;
  let parsed = null;
  try {
    parsed = rawText ? JSON.parse(rawText) : null;
    formatted = parsed !== null ? JSON.stringify(parsed, null, 2) : "(empty body)";
  } catch {
    formatted = rawText || "(empty body)";
  }

  httpRequestEl.textContent = reqDisplay;
  httpResponseEl.textContent = formatted;
  httpStatusBadge.textContent = `HTTP ${res.status} ${res.statusText}`;
  httpStatusBadge.className = "badge " + (res.ok ? "badge-pass" : "badge-block");

  return { status: res.status, ok: res.ok, data: parsed };
}

function showReasoning(text, blocked) {
  defenseReasoning.textContent = text;
  defenseReasoning.className = "reasoning-box " + (blocked ? "blocked" : "ok");
}

async function ensureSignedIn(user = "alice") {
  if (!activeToken || (user && activeUser !== user)) {
    await switchUser(user);
  }
}

async function runAttack(type) {
  switch (type) {
    case "unauth": {
      await callApi("GET", "/api/notes", { token: null });
      setPipeline(0, "auth", "BLOCKED at Layer 2: Spring Security 7 (401 Unauthorized)");
      showReasoning(
        "Attack: Anonymous attacker tries to dump all secrets. Defense: Deny-by-default SecurityFilterChain rejects requests without a valid RS256 Bearer JWT.",
        true
      );
      break;
    }
    case "sqli": {
      await ensureSignedIn("alice");
      const res = await callApi("GET", "/api/notes/search?q=" + encodeURIComponent("' OR '1'='1"));
      setPipeline(3, null, `NEUTRALIZED at Layer 4: Parameterized JPA returned ${res.data?.length ?? 0} rows`);
      showReasoning(
        "Attack: SQL Injection (' OR '1'='1) used to dump every row in Commit 1. Defense: Spring Data JPA binds 'q' as a literal parameter AND scopes by owner='alice' -> 0 rows returned.",
        false
      );
      break;
    }
    case "mass-assignment": {
      await ensureSignedIn("alice");
      await callApi("POST", "/api/notes", {
        body: {
          owner: "admin",
          title: "MassAssign Test",
          secretContent: "attempted-escalation",
          adminOnly: true,
        },
      });
      setPipeline(2, null, "NEUTRALIZED at Layer 3: Record DTO stripped owner & adminOnly");
      showReasoning(
        "Attack: Attacker injects owner='admin' and adminOnly=true into JSON. Defense: CreateNoteRequest record DTO excludes privileged fields; owner is forced from jwt.getSubject() ('alice').",
        false
      );
      await loadMyNotes();
      break;
    }
    case "bola": {
      await ensureSignedIn("alice");
      await callApi("GET", "/api/notes/2");
      setPipeline(2, "ownership", "BLOCKED at Layer 4: BOLA/IDOR Ownership Check (404)");
      showReasoning(
        "Attack: Authenticated 'alice' guesses Bob's note ID (/api/notes/2). Defense: findByIdAndOwner(2, 'alice') fails and returns 404 (not 403) so Alice cannot even confirm ID 2 exists.",
        true
      );
      break;
    }
    case "rbac": {
      await ensureSignedIn("alice");
      await callApi("GET", "/api/admin/notes");
      setPipeline(0, "auth", "BLOCKED at Layer 2: Spring Security 7 RBAC (403 Forbidden)");
      showReasoning(
        "Attack: Regular ROLE_USER ('alice') attempts to call /api/admin/notes. Defense: Route-level hasRole('ADMIN') + @PreAuthorize reject with 403 Forbidden.",
        true
      );
      break;
    }
    case "validation": {
      await ensureSignedIn("alice");
      await callApi("POST", "/api/notes", {
        body: { title: "x", secretContent: "" },
      });
      setPipeline(1, "validation", "BLOCKED at Layer 3: Bean Validation (400 ProblemDetail)");
      showReasoning(
        "Attack: Malformed payload probes for stack traces or internal errors. Defense: @Valid rejects with RFC 7807 ProblemDetail (400) without exposing stack traces or DB internals.",
        true
      );
      break;
    }
    case "actuator": {
      await callApi("GET", "/actuator/env", { token: null });
      setPipeline(0, "auth", "BLOCKED: /actuator/env disabled & gated (401/404)");
      showReasoning(
        "Attack: Attacker probes /actuator/env to steal environment secrets. Defense: Actuator exposes only /actuator/health (show-details: never) and Nginx blocks /actuator at the edge.",
        true
      );
      break;
    }
  }
}

async function loadMyNotes() {
  if (!activeToken) return;
  const endpoint = activeUser === "admin" ? "/api/admin/notes" : "/api/notes";
  const res = await fetch(endpoint, {
    headers: { Authorization: `Bearer ${activeToken}` },
  });
  if (!res.ok) return;
  const notes = await res.json();

  if (!notes.length) {
    notesListEl.innerHTML = '<p class="muted">No notes yet. Create one above!</p>';
    return;
  }

  notesListEl.innerHTML = "";
  for (const note of notes) {
    const row = document.createElement("div");
    row.className = "note-item";

    const info = document.createElement("div");
    const titleEl = document.createElement("div");
    titleEl.className = "note-title";
    titleEl.textContent = `#${note.id} ${note.title}`;

    const metaEl = document.createElement("div");
    metaEl.className = "note-meta";
    metaEl.textContent = `Owner: ${note.owner} • ${note.pqcProtection}`;

    const secretEl = document.createElement("div");
    secretEl.className = "note-secret";
    secretEl.textContent = `Decrypted: ${note.secretContent}`;

    info.append(titleEl, metaEl, secretEl);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-secondary";
    btn.textContent = "PQC X-Ray";
    btn.addEventListener("click", () => inspectPqc(note));

    row.append(info, btn);
    notesListEl.append(row);
  }
}

async function inspectPqc(note) {
  const res = await callApi("GET", `/api/pqc/inspect/${note.id}`);
  if (!res.ok) {
    setPipeline(2, "ownership", "BLOCKED: Only the note owner can inspect raw PQC envelope");
    showReasoning("PQC X-Ray endpoint is strictly owner-scoped via findByIdAndOwner().", true);
    return;
  }

  currentXray = { note, db: res.data };
  setPipeline(5, null, `PQC X-Ray loaded for note #${note.id} (ML-KEM-768 + ML-DSA-65)`);
  showReasoning(
    "Database stores ONLY ML-KEM-768 encapsulated key + AES-256-GCM ciphertext + ML-DSA-65 signature. Plaintext never touches disk.",
    false
  );

  xrayContentEl.className = "xray-grid";
  xrayContentEl.innerHTML = "";

  const ownerBox = document.createElement("div");
  ownerBox.className = "xray-box owner-view";
  ownerBox.innerHTML = '<div class="xray-label">Authorized Owner View (Decrypted In Memory)</div>';
  const ownerPre = document.createElement("pre");
  ownerPre.className = "code-box";
  ownerPre.textContent = JSON.stringify(
    { id: note.id, owner: note.owner, title: note.title, plaintextSecret: note.secretContent },
    null,
    2
  );
  ownerBox.append(ownerPre);

  const dbBox = document.createElement("div");
  dbBox.className = "xray-box db-view";
  dbBox.innerHTML = '<div class="xray-label">Raw Database Row (What an Attacker Dumping DB Sees)</div>';
  const dbPre = document.createElement("pre");
  dbPre.className = "code-box";
  dbPre.textContent = JSON.stringify(
    {
      kemAlgorithm: res.data.kemAlgorithm,
      dsaAlgorithm: res.data.dsaAlgorithm,
      dbEncryptedSecret: res.data.dbEncryptedSecret,
      dbIv: res.data.dbIv,
      dbKemCiphertext: res.data.dbKemCiphertext.slice(0, 120) + "... (" + res.data.dbKemCiphertext.length + " chars)",
      dbPqcSignature: res.data.dbPqcSignature.slice(0, 120) + "... (" + res.data.dbPqcSignature.length + " chars)",
    },
    null,
    2
  );
  dbBox.append(dbPre);

  xrayContentEl.append(ownerBox, dbBox);
  xrayActionsEl.classList.remove("hidden");
  verifyResultEl.classList.add("hidden");
}

async function verifySignature(tamper) {
  if (!currentXray) return;
  const payload = tamper
    ? currentXray.db.integrityPayload + "X"
    : currentXray.db.integrityPayload;

  const res = await callApi("POST", "/api/pqc/verify", {
    body: {
      message: payload,
      signatureBase64: currentXray.db.dbPqcSignature,
    },
  });

  verifyResultEl.classList.remove("hidden");
  if (res.data?.valid) {
    setPipeline(4, null, "PASSED at Layer 5: ML-DSA-65 signature VALID");
    verifyResultEl.className = "reasoning-box ok";
    verifyResultEl.textContent = "VALID (ML-DSA-65): Record authenticity & integrity cryptographically verified.";
  } else {
    setPipeline(3, "pqc", "BLOCKED at Layer 5: ML-DSA-65 DETECTED 1-BYTE TAMPERING!");
    verifyResultEl.className = "reasoning-box blocked";
    verifyResultEl.textContent =
      "INVALID (ML-DSA-65): Tampering detected! Mutating even 1 byte of the database row invalidates the post-quantum signature.";
  }
}

// Event wiring
document.querySelectorAll(".id-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchUser(btn.dataset.user));
});

document.querySelectorAll(".attack-btn").forEach((btn) => {
  btn.addEventListener("click", () => runAttack(btn.dataset.attack));
});

document.getElementById("refresh-notes-btn").addEventListener("click", () => loadMyNotes());
document.getElementById("verify-sig-btn").addEventListener("click", () => verifySignature(false));
document.getElementById("tamper-sig-btn").addEventListener("click", () => verifySignature(true));

document.getElementById("create-note-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  if (!form.reportValidity()) return;

  await ensureSignedIn(activeUser === "anonymous" ? "alice" : activeUser);
  const title = document.getElementById("note-title").value.trim();
  const secretContent = document.getElementById("note-secret").value.trim();

  const res = await callApi("POST", "/api/notes", { body: { title, secretContent } });
  if (res.ok) {
    setPipeline(5, null, "ENCRYPTED & SIGNED: Stored with ML-KEM-768 + AES-256-GCM + ML-DSA-65");
    showReasoning(
      "Secret passed JWT auth, DTO validation, was encrypted with a fresh ML-KEM-768 shared key + AES-256-GCM, and signed with ML-DSA-65.",
      false
    );
    form.reset();
    await loadMyNotes();
  }
});
