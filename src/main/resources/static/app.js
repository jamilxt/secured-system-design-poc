const DEMO_PASSWORDS = {
  alice: "AliceStrongPass!2026",
  bob: "BobStrongPass!2026",
  admin: "AdminStrongPass!2026",
};

let activeUser = "anonymous";
let activeToken = null;
let currentXray = null;

const pipelineStatus = document.getElementById("pipeline-status");
const jwtClaimsEl = document.getElementById("jwt-claims");
const jwtUserBadge = document.getElementById("jwt-user-badge");
const pqcKeysEl = document.getElementById("pqc-keys");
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
  pipelineStatus.className = "status-pill " + (blockedAtStage ? "status-block" : "status-pass");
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

function activateTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const isActive = btn.dataset.tab === tabName;
    btn.classList.toggle("active", isActive);
    btn.setAttribute("aria-selected", String(isActive));
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
}

async function switchUser(user) {
  activeUser = user;
  document.querySelectorAll(".seg-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.user === user);
  });

  if (user === "anonymous") {
    activeToken = null;
    jwtClaimsEl.textContent = "Not authenticated (no Bearer token).";
    jwtUserBadge.textContent = "Anonymous";
    jwtUserBadge.className = "status-pill status-idle";
    notesListEl.innerHTML = '<p class="empty-state">Select Alice, Bob, or Admin in the top bar to view encrypted notes.</p>';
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
  jwtUserBadge.textContent = `${user} (RS256)`;
  jwtUserBadge.className = "status-pill status-pass";
  setPipeline(1, null, `Authenticated as ${user}`);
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
  httpStatusBadge.textContent = `${res.status} ${res.statusText}`;
  httpStatusBadge.className = "status-pill " + (res.ok ? "status-pass" : "status-block");

  return { status: res.status, ok: res.ok, data: parsed };
}

function showReasoning(text, blocked) {
  defenseReasoning.textContent = text;
  defenseReasoning.className = "callout " + (blocked ? "callout-block" : "callout-pass");
}

async function ensureSignedIn(user = "alice") {
  if (!activeToken || (user && activeUser !== user)) {
    await switchUser(user);
  }
}

// Judges an attack by what the server returned, so a broken defense is reported as broken.
function reportAttack(res, { defended, passedUpTo, blockedAt = null, summary, reasoning, expected }) {
  if (defended) {
    setPipeline(passedUpTo, blockedAt, summary);
    showReasoning(reasoning, blockedAt !== null);
    return;
  }
  setPipeline(-1, null, `NOT DEFENDED (HTTP ${res.status})`);
  pipelineStatus.className = "status-pill status-block";
  showReasoning(`Defense not confirmed: expected ${expected}, but the server returned HTTP ${res.status}. See the response below.`, true);
}

// Uses a note that really exists, so a 404 proves the ownership check and not just a missing id.
async function findBobsNoteId() {
  const login = await fetch("/api/auth/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "bob", password: DEMO_PASSWORDS.bob }),
  });
  if (!login.ok) return null;
  const { accessToken } = await login.json();
  const res = await fetch("/api/notes", { headers: { Authorization: `Bearer ${accessToken}` } });
  if (!res.ok) return null;
  const notes = await res.json();
  return notes[0]?.id ?? null;
}

async function runAttack(type, rowEl) {
  document.querySelectorAll(".attack-row").forEach((r) => r.classList.remove("selected"));
  if (rowEl) rowEl.classList.add("selected");

  switch (type) {
    case "unauth": {
      const res = await callApi("GET", "/api/notes", { token: null });
      reportAttack(res, {
        defended: res.status === 401,
        expected: "401",
        passedUpTo: 0,
        blockedAt: "auth",
        summary: "Blocked at Spring Security 7 (401)",
        reasoning:
          "Unauthenticated dump blocked: deny-by-default SecurityFilterChain rejects requests without a valid RS256 Bearer JWT.",
      });
      break;
    }
    case "sqli": {
      await ensureSignedIn("alice");
      const res = await callApi("GET", "/api/notes/search?q=" + encodeURIComponent("' OR '1'='1"));
      reportAttack(res, {
        defended: res.status === 200 && res.data?.length === 0,
        expected: "200 with 0 rows",
        passedUpTo: 3,
        summary: "SQLi neutralized (0 rows)",
        reasoning:
          "SQL Injection neutralized: Spring Data JPA binds 'q' as a literal parameter and scopes results to owner='alice' (0 rows returned).",
      });
      break;
    }
    case "mass-assignment": {
      await ensureSignedIn("alice");
      const res = await callApi("POST", "/api/notes", {
        body: {
          owner: "admin",
          title: "MassAssign Check",
          secretContent: "attempted-escalation",
          adminOnly: true,
        },
      });
      reportAttack(res, {
        defended: res.status === 201 && res.data?.owner === "alice",
        expected: "201 with owner 'alice'",
        passedUpTo: 2,
        summary: "Mass assignment stripped by Record DTO",
        reasoning:
          "Mass Assignment neutralized: CreateNoteRequest excludes owner and adminOnly; owner is derived strictly from jwt.getSubject() ('alice').",
      });
      await loadMyNotes();
      break;
    }
    case "bola": {
      await ensureSignedIn("alice");
      const bobsNoteId = await findBobsNoteId();
      if (bobsNoteId === null) {
        setPipeline(-1, null, "Inconclusive");
        pipelineStatus.className = "status-pill status-idle";
        showReasoning("Inconclusive: could not find one of Bob's notes to target. Wait a moment and try again.", true);
        break;
      }
      const res = await callApi("GET", `/api/notes/${bobsNoteId}`);
      reportAttack(res, {
        defended: res.status === 404,
        expected: "404",
        passedUpTo: 2,
        blockedAt: "ownership",
        summary: "Blocked at BOLA / Ownership (404)",
        reasoning: `Cross-user BOLA/IDOR blocked: note ${bobsNoteId} exists and belongs to Bob, but findByIdAndOwner(${bobsNoteId}, 'alice') returns 404 to prevent ID enumeration.`,
      });
      break;
    }
    case "rbac": {
      await ensureSignedIn("alice");
      const res = await callApi("GET", "/api/admin/notes");
      reportAttack(res, {
        defended: res.status === 403,
        expected: "403",
        passedUpTo: 0,
        blockedAt: "auth",
        summary: "Blocked at Spring Security 7 RBAC (403)",
        reasoning:
          "Privilege escalation blocked: ROLE_USER ('alice') is denied /api/admin/notes by route-level hasRole('ADMIN') and @PreAuthorize.",
      });
      break;
    }
    case "validation": {
      await ensureSignedIn("alice");
      const res = await callApi("POST", "/api/notes", {
        body: { title: "x", secretContent: "" },
      });
      reportAttack(res, {
        defended: res.status === 400,
        expected: "400",
        passedUpTo: 1,
        blockedAt: "validation",
        summary: "Blocked at Bean Validation (400)",
        reasoning:
          "Malformed input rejected with RFC 7807 ProblemDetail (400). Stack traces and internal schema details are never exposed.",
      });
      break;
    }
    case "actuator": {
      const res = await callApi("GET", "/actuator/env", { token: null });
      const blockedByNginx = res.status === 404;
      reportAttack(res, {
        defended: blockedByNginx || res.status === 401,
        expected: "404 from Nginx or 401 from the app",
        passedUpTo: blockedByNginx ? -1 : 0,
        blockedAt: blockedByNginx ? "nginx" : "auth",
        summary: `Blocked: /actuator/env (${res.status})`,
        reasoning:
          "Actuator recon blocked: only /actuator/health (show-details: never) is enabled, and Nginx denies /actuator at the edge.",
      });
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
    notesListEl.innerHTML = '<p class="empty-state">No notes yet. Create one above.</p>';
    return;
  }

  notesListEl.innerHTML = "";
  for (const note of notes) {
    const row = document.createElement("div");
    row.className = "note-row";

    const info = document.createElement("div");
    const titleEl = document.createElement("div");
    titleEl.className = "note-title";
    titleEl.textContent = `#${note.id} ${note.title}`;

    const metaEl = document.createElement("div");
    metaEl.className = "note-meta";
    metaEl.textContent = `Owner: ${note.owner} · ${note.pqcProtection}`;

    const secretEl = document.createElement("div");
    secretEl.className = "note-secret";
    secretEl.textContent = note.integrityVerified
      ? note.secretContent
      : "Integrity check failed: this row was changed outside the application. Secret withheld.";

    info.append(titleEl, metaEl, secretEl);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-ghost";
    btn.textContent = "Inspect PQC";
    btn.addEventListener("click", () => inspectPqc(note));

    row.append(info, btn);
    notesListEl.append(row);
  }
}

async function inspectPqc(note) {
  const res = await callApi("GET", `/api/pqc/inspect/${note.id}`);
  if (!res.ok) {
    setPipeline(2, "ownership", "Blocked: Owner-only PQC inspection");
    return;
  }

  currentXray = { note, db: res.data };
  setPipeline(5, null, `PQC X-Ray loaded for note #${note.id}`);

  xrayContentEl.className = "xray-stack";
  xrayContentEl.innerHTML = "";

  const ownerCard = document.createElement("div");
  ownerCard.className = "xray-card owner";
  ownerCard.innerHTML = '<div class="xray-card-title">Authorized Owner View (Decrypted in Memory)</div>';
  const ownerPre = document.createElement("pre");
  ownerPre.className = "code-block";
  ownerPre.textContent = JSON.stringify(
    { id: note.id, owner: note.owner, title: note.title, plaintextSecret: note.secretContent },
    null,
    2
  );
  ownerCard.append(ownerPre);

  const dbCard = document.createElement("div");
  dbCard.className = "xray-card db";
  dbCard.innerHTML = '<div class="xray-card-title">Raw Database Row (ML-KEM-768 + AES-256-GCM + ML-DSA-65)</div>';
  const dbPre = document.createElement("pre");
  dbPre.className = "code-block";
  dbPre.textContent = JSON.stringify(
    {
      kemAlgorithm: res.data.kemAlgorithm,
      dsaAlgorithm: res.data.dsaAlgorithm,
      dbEncryptedSecret: res.data.dbEncryptedSecret,
      dbIv: res.data.dbIv,
      dbKemCiphertext: res.data.dbKemCiphertext.slice(0, 96) + `... (${res.data.dbKemCiphertext.length} chars)`,
      dbPqcSignature: res.data.dbPqcSignature.slice(0, 96) + `... (${res.data.dbPqcSignature.length} chars)`,
    },
    null,
    2
  );
  dbCard.append(dbPre);

  xrayContentEl.append(ownerCard, dbCard);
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
    setPipeline(4, null, "ML-DSA-65 signature valid");
    verifyResultEl.className = "callout callout-pass";
    verifyResultEl.textContent = "VALID (ML-DSA-65): Record authenticity and integrity verified.";
  } else {
    setPipeline(3, "pqc", "ML-DSA-65 detected 1-byte tampering");
    verifyResultEl.className = "callout callout-block";
    verifyResultEl.textContent =
      "INVALID (ML-DSA-65): Tampering detected. Mutating a single byte of the database row invalidates the post-quantum signature.";
  }
}

async function loadPqcKeys() {
  await ensureSignedIn(activeUser === "anonymous" ? "alice" : activeUser);
  const res = await fetch("/api/pqc/public-keys", {
    headers: { Authorization: `Bearer ${activeToken}` },
  });
  if (!res.ok) return;
  const data = await res.json();
  pqcKeysEl.textContent = JSON.stringify(
    {
      kemAlgorithm: data.kemAlgorithm,
      dsaAlgorithm: data.dsaAlgorithm,
      mlKemPublicKeyBase64: data.mlKemPublicKeyBase64.slice(0, 140) + `... (${data.mlKemPublicKeyBase64.length} chars)`,
      mlDsaPublicKeyBase64: data.mlDsaPublicKeyBase64.slice(0, 140) + `... (${data.mlDsaPublicKeyBase64.length} chars)`,
    },
    null,
    2
  );
}

// Event bindings
document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => activateTab(btn.dataset.tab));
});

document.querySelectorAll(".seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchUser(btn.dataset.user));
});

document.querySelectorAll(".attack-row").forEach((row) => {
  row.addEventListener("click", () => runAttack(row.dataset.attack, row));
});

document.getElementById("refresh-notes-btn").addEventListener("click", () => loadMyNotes());
document.getElementById("verify-sig-btn").addEventListener("click", () => verifySignature(false));
document.getElementById("tamper-sig-btn").addEventListener("click", () => verifySignature(true));
document.getElementById("load-keys-btn").addEventListener("click", () => loadPqcKeys());

document.getElementById("create-note-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  if (!form.reportValidity()) return;

  await ensureSignedIn(activeUser === "anonymous" ? "alice" : activeUser);
  const title = document.getElementById("note-title").value.trim();
  const secretContent = document.getElementById("note-secret").value.trim();

  const res = await callApi("POST", "/api/notes", { body: { title, secretContent } });
  if (res.ok) {
    setPipeline(5, null, "Encrypted (ML-KEM-768) & Signed (ML-DSA-65)");
    form.reset();
    await loadMyNotes();
  }
});
