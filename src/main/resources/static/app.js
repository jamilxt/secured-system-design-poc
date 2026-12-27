const DEMO_PASSWORDS = {
  alice: "AliceStrongPass!2026",
  bob: "BobStrongPass!2026",
  admin: "AdminStrongPass!2026",
};

const STAGES = ["client", "nginx", "auth", "validation", "ownership", "pqc", "db"];
const STAGE_LABELS = {
  client: "Client",
  nginx: "Nginx edge",
  auth: "Spring Security",
  validation: "DTO validation",
  ownership: "Ownership",
  pqc: "Java 25 PQC",
  db: "Storage",
};

let activeUser = "anonymous";
let activeToken = null;
let currentXray = null;
let jwtTimer = null;

const pipelineStatus = document.getElementById("pipeline-status");
const jwtClaimsEl = document.getElementById("jwt-claims");
const jwtVisualEl = document.getElementById("jwt-visual");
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
const nginxDetailEl = document.getElementById("nginx-detail");
const bolaPathEl = document.getElementById("bola-path");

function nginxInPath() {
  return location.protocol === "https:" || location.port === "443" || location.port === "";
}

function syncNginxCopy() {
  nginxDetailEl.textContent = nginxInPath()
    ? "TLS, rate limit, /actuator deny"
    : "Bypassed on local HTTP";
}

function setPath({ passed = [], blocked = null, skipped = [], summary = "", tone = "idle" } = {}) {
  document.querySelectorAll(".station").forEach((el) => {
    const stage = el.dataset.stage;
    el.classList.remove("passed", "blocked", "skipped", "current");
    if (skipped.includes(stage)) el.classList.add("skipped");
    else if (blocked === stage) el.classList.add("blocked", "current");
    else if (passed.includes(stage)) el.classList.add("passed");
  });

  pipelineStatus.textContent = summary;
  pipelineStatus.className = "verdict " + (
    tone === "block" ? "verdict-block" : tone === "pass" ? "verdict-pass" : "verdict-idle"
  );
}

function pathThrough(lastPassed, blocked = null) {
  const skipped = nginxInPath() ? [] : ["nginx"];
  const passed = [];
  for (const stage of STAGES) {
    if (skipped.includes(stage)) continue;
    if (blocked && stage === blocked) break;
    passed.push(stage);
    if (stage === lastPassed) break;
  }
  return { passed, skipped, blocked };
}

function decodeJwtPart(token, index) {
  const part = token.split(".")[index];
  const json = atob(part.replace(/-/g, "+").replace(/_/g, "/"));
  return JSON.parse(json);
}

function formatRemaining(exp) {
  const seconds = Math.max(0, exp - Math.floor(Date.now() / 1000));
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return `${mins}m ${String(secs).padStart(2, "0")}s`;
}

function renderJwt(token) {
  if (jwtTimer) {
    clearInterval(jwtTimer);
    jwtTimer = null;
  }

  if (!token) {
    jwtVisualEl.className = "jwt-visual empty-state";
    jwtVisualEl.textContent = "Sign in to split the token into header, payload, and signature.";
    jwtClaimsEl.innerHTML = "<div><dt>Status</dt><dd>Not authenticated</dd></div>";
    return;
  }

  try {
    const header = decodeJwtPart(token, 0);
    const payload = decodeJwtPart(token, 1);
    const signature = token.split(".")[2] || "";

    jwtVisualEl.className = "jwt-visual";
    jwtVisualEl.replaceChildren(
      jwtPart("Header", "jwt-header", JSON.stringify(header, null, 2), `${header.alg || "JWT"}`),
      jwtPart("Payload", "jwt-payload", JSON.stringify(payload, null, 2), payload.sub || "claims"),
      jwtPart("Signature", "jwt-sign", signature.slice(0, 88) + (signature.length > 88 ? "…" : ""), `${signature.length} chars`)
    );

    const paintClaims = () => {
      jwtClaimsEl.replaceChildren(
        claimRow("Subject", payload.sub || "—"),
        claimRow("Issuer", payload.iss || "—"),
        claimRow("Roles", Array.isArray(payload.roles) ? payload.roles.join(", ") : "—"),
        claimRow("Expires", payload.exp ? `${new Date(payload.exp * 1000).toLocaleTimeString()} · ${formatRemaining(payload.exp)} left` : "—")
      );
    };
    paintClaims();
    jwtTimer = setInterval(paintClaims, 1000);
  } catch {
    jwtVisualEl.className = "jwt-visual empty-state";
    jwtVisualEl.textContent = "Unable to decode JWT.";
  }
}

function jwtPart(title, className, body, meta) {
  const wrap = document.createElement("div");
  wrap.className = `jwt-part ${className}`;
  const head = document.createElement("header");
  const name = document.createElement("span");
  name.textContent = title;
  const info = document.createElement("span");
  info.textContent = meta;
  head.append(name, info);
  const pre = document.createElement("pre");
  pre.textContent = body;
  wrap.append(head, pre);
  return wrap;
}

function claimRow(label, value) {
  const row = document.createElement("div");
  const dt = document.createElement("dt");
  const dd = document.createElement("dd");
  dt.textContent = label;
  dd.textContent = value;
  row.append(dt, dd);
  return row;
}

function activateTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const selected = btn.dataset.tab === tabName;
    btn.setAttribute("aria-selected", String(selected));
    btn.tabIndex = selected ? 0 : -1;
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.hidden = panel.id !== `tab-${tabName}`;
  });
}

function bindTabs() {
  const tabs = [...document.querySelectorAll(".tab-btn")];
  tabs.forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  });
  document.querySelector(".tablist").addEventListener("keydown", (event) => {
    const current = tabs.findIndex((tab) => tab.getAttribute("aria-selected") === "true");
    let next = current;
    if (event.key === "ArrowRight") next = (current + 1) % tabs.length;
    else if (event.key === "ArrowLeft") next = (current - 1 + tabs.length) % tabs.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = tabs.length - 1;
    else return;
    event.preventDefault();
    activateTab(tabs[next].dataset.tab);
    tabs[next].focus();
  });
}

function resetXray() {
  currentXray = null;
  xrayContentEl.className = "empty-state";
  xrayContentEl.textContent = "Choose Inspect PQC on a note to compare the owner’s plaintext view with the ciphertext, IV, KEM blob, and signature stored in the database.";
  xrayActionsEl.classList.add("hidden");
  verifyResultEl.classList.add("hidden");
  verifyResultEl.textContent = "";
}

async function switchUser(user) {
  activeUser = user;
  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.user === user);
  });
  resetXray();

  if (user === "anonymous") {
    activeToken = null;
    jwtUserBadge.textContent = "Anonymous";
    jwtUserBadge.className = "status-pill status-idle";
    renderJwt(null);
    notesListEl.innerHTML = '<p class="empty-state">Sign in as Alice, Bob, or Admin to view notes. Secrets are decrypted only for the authorized caller.</p>';
    setPath({ summary: "Anonymous. Protected routes should stop at Spring Security.", tone: "idle" });
    return;
  }

  const res = await fetch("/api/auth/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: user, password: DEMO_PASSWORDS[user] }),
  });
  const data = await res.json();
  activeToken = data.accessToken;
  jwtUserBadge.textContent = `${user} · RS256`;
  jwtUserBadge.className = "status-pill status-pass";
  renderJwt(activeToken);

  const path = pathThrough("auth");
  setPath({
    ...path,
    summary: `Authenticated as ${user}. JWT accepted by Spring Security.`,
    tone: "pass",
  });
  await loadMyNotes();
}

async function callApi(method, url, { body = null, token = activeToken, record = true } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== null) headers["Content-Type"] = "application/json";

  if (record) {
    httpRequestEl.textContent = [
      `${method} ${url}`,
      token ? "Authorization: Bearer <RS256-JWT>" : "Authorization: (none)",
      body !== null ? `\n${JSON.stringify(body, null, 2)}` : "",
    ].join("\n");
  }

  const res = await fetch(url, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
  });

  const rawText = await res.text();
  let parsed = null;
  let formatted = rawText || "(empty body)";
  try {
    parsed = rawText ? JSON.parse(rawText) : null;
    formatted = parsed !== null ? JSON.stringify(parsed, null, 2) : "(empty body)";
  } catch {
    formatted = rawText || "(empty body)";
  }

  if (record) {
    httpResponseEl.textContent = formatted;
    httpStatusBadge.textContent = `${res.status} ${res.statusText}`;
    httpStatusBadge.className = "status-pill " + (res.ok ? "status-pass" : "status-block");
  }
  return { status: res.status, ok: res.ok, data: parsed };
}

// The verdict follows what the server really returned, so a broken defense is reported as broken.
function showVerdict({ defended, outcome, expected, actual, layer, reasoning, blocked }) {
  if (!defended) {
    outcome = "Not defended";
    layer = "Not stopped";
    reasoning = `Expected ${expected}, but the server returned ${actual}. See the response below.`;
    blocked = true;
    setPath({ summary: "The defense did not behave as expected.", tone: "block" });
  }
  document.getElementById("verdict-outcome").textContent = outcome;
  document.getElementById("verdict-expected").textContent = expected;
  document.getElementById("verdict-actual").textContent = actual;
  document.getElementById("verdict-layer").textContent = layer;
  defenseReasoning.textContent = reasoning;
  defenseReasoning.className = "callout " + (blocked ? "callout-block" : "callout-pass");
}

async function ensureSignedIn(user = "alice") {
  if (!activeToken || (user && activeUser !== user)) {
    await switchUser(user);
  }
}

async function findForeignNoteId() {
  // A note that really exists and belongs to Bob, so a 404 proves the ownership check.
  const login = await fetch("/api/auth/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "bob", password: DEMO_PASSWORDS.bob }),
  });
  if (login.ok) {
    const { accessToken } = await login.json();
    const res = await fetch("/api/notes", { headers: { Authorization: `Bearer ${accessToken}` } });
    const notes = res.ok ? await res.json() : [];
    if (notes.length) return notes[0].id;
  }
  const mineRes = await fetch("/api/notes", {
    headers: { Authorization: `Bearer ${activeToken}` },
  });
  const mine = mineRes.ok ? await mineRes.json() : [];
  const mineIds = new Set(mine.map((note) => note.id));
  for (let id = 1; id <= 30; id += 1) {
    if (!mineIds.has(id)) return id;
  }
  return 2;
}

async function runAttack(type, rowEl) {
  document.querySelectorAll(".attack-row").forEach((row) => row.classList.remove("selected"));
  if (rowEl) rowEl.classList.add("selected");

  switch (type) {
    case "unauth": {
      const res = await callApi("GET", "/api/notes", { token: null });
      const path = pathThrough("client", "auth");
      setPath({ ...path, summary: "Stopped at Spring Security. No JWT, so the dump never reached the vault.", tone: "block" });
      showVerdict({
        defended: res.status === 401,
        outcome: "Blocked",
        expected: "401",
        actual: String(res.status),
        layer: STAGE_LABELS.auth,
        reasoning: "Deny-by-default security rejects /api/notes when the Authorization header is missing.",
        blocked: true,
      });
      break;
    }
    case "sqli": {
      await ensureSignedIn("alice");
      const res = await callApi("GET", "/api/notes/search?q=" + encodeURIComponent("' OR '1'='1"));
      const rows = Array.isArray(res.data) ? res.data.length : 0;
      const path = pathThrough("db");
      setPath({ ...path, summary: `SQL injection treated as a literal search string. ${rows} row(s) returned.`, tone: "pass" });
      showVerdict({
        defended: res.status === 200 && Array.isArray(res.data) && rows === 0,
        outcome: "Neutralized",
        expected: "0 rows",
        actual: `${rows} rows, HTTP ${res.status}`,
        layer: "Reached storage safely",
        reasoning: "JPA binds q as a parameter and still scopes the query to owner=alice, so the tautology never becomes SQL.",
        blocked: false,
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
      const path = pathThrough("db");
      setPath({ ...path, summary: "Mass assignment stripped. Note stored under Alice, not admin.", tone: "pass" });
      showVerdict({
        defended: res.status === 201 && res.data?.owner === "alice",
        outcome: "Neutralized",
        expected: "owner=alice",
        actual: res.data?.owner ? `owner=${res.data.owner}, HTTP ${res.status}` : `HTTP ${res.status}`,
        layer: STAGE_LABELS.validation,
        reasoning: "CreateNoteRequest has no owner or adminOnly field. The server takes the owner from the JWT subject.",
        blocked: false,
      });
      await loadMyNotes();
      break;
    }
    case "bola": {
      await ensureSignedIn("alice");
      const foreignId = await findForeignNoteId();
      bolaPathEl.textContent = `Alice requests /api/notes/${foreignId}`;
      const res = await callApi("GET", `/api/notes/${foreignId}`);
      const path = pathThrough("validation", "ownership");
      setPath({ ...path, summary: `Stopped at ownership. Alice cannot read note ${foreignId}.`, tone: "block" });
      showVerdict({
        defended: res.status === 404,
        outcome: "Blocked",
        expected: "404",
        actual: String(res.status),
        layer: STAGE_LABELS.ownership,
        reasoning: `findByIdAndOwner(${foreignId}, "alice") returns empty, and the API answers 404 so the other user's id is not confirmed.`,
        blocked: true,
      });
      break;
    }
    case "rbac": {
      await ensureSignedIn("alice");
      const res = await callApi("GET", "/api/admin/notes");
      const path = pathThrough("client", "auth");
      setPath({ ...path, summary: "Stopped at Spring Security RBAC. USER cannot open the admin audit route.", tone: "block" });
      showVerdict({
        defended: res.status === 403,
        outcome: "Blocked",
        expected: "403",
        actual: String(res.status),
        layer: STAGE_LABELS.auth,
        reasoning: "Route matcher and @PreAuthorize both require ROLE_ADMIN. Alice only has ROLE_USER.",
        blocked: true,
      });
      break;
    }
    case "validation": {
      await ensureSignedIn("alice");
      const res = await callApi("POST", "/api/notes", {
        body: { title: "x", secretContent: "" },
      });
      const path = pathThrough("auth", "validation");
      setPath({ ...path, summary: "Stopped at DTO validation. The body never reached persistence.", tone: "block" });
      showVerdict({
        defended: res.status === 400,
        outcome: "Blocked",
        expected: "400",
        actual: String(res.status),
        layer: STAGE_LABELS.validation,
        reasoning: "Bean Validation rejects the short title and empty secret, and the error body stays an RFC 7807 problem with no stack trace.",
        blocked: true,
      });
      break;
    }
    case "actuator": {
      const res = await callApi("GET", "/actuator/env", { token: null });
      const blockedAt = nginxInPath() && res.status === 404 ? "nginx" : "auth";
      const path = pathThrough(blockedAt === "nginx" ? "client" : "nginx", blockedAt);
      setPath({
        ...path,
        summary: blockedAt === "nginx"
          ? "Stopped at Nginx. /actuator is denied at the edge."
          : "Stopped at the application. /actuator/env is not exposed.",
        tone: "block",
      });
      showVerdict({
        defended: res.status === 401 || res.status === 404,
        outcome: "Blocked",
        expected: "401 or 404",
        actual: String(res.status),
        layer: STAGE_LABELS[blockedAt],
        reasoning: "Only /actuator/health is enabled, with details hidden. Behind Nginx, /actuator is also denied at the edge.",
        blocked: true,
      });
      break;
    }
  }
}

function maskSecret(value) {
  return "•".repeat(Math.min(18, Math.max(8, value.length)));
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
    notesListEl.innerHTML = '<p class="empty-state">No notes yet. Encrypt one above to see the owner view and the disk view.</p>';
    return;
  }

  notesListEl.replaceChildren();
  for (const note of notes) {
    const row = document.createElement("div");
    row.className = "note-row";

    const info = document.createElement("div");
    const titleEl = document.createElement("div");
    titleEl.className = "note-title";
    titleEl.textContent = `#${note.id} ${note.title}`;

    const metaEl = document.createElement("div");
    metaEl.className = "note-meta";
    metaEl.textContent = `Owner ${note.owner} · ${note.pqcProtection}`;

    if (note.integrityVerified === false) {
      note.secretContent = "Integrity check failed: this row was changed outside the application. Secret withheld.";
    }

    const secretRow = document.createElement("div");
    secretRow.className = "secret-row";
    const secretEl = document.createElement("div");
    secretEl.className = "note-secret masked";
    secretEl.textContent = maskSecret(note.secretContent);
    const revealBtn = document.createElement("button");
    revealBtn.type = "button";
    revealBtn.className = "btn btn-ghost";
    revealBtn.textContent = "Reveal";
    revealBtn.addEventListener("click", () => {
      const hidden = secretEl.classList.toggle("masked");
      secretEl.textContent = hidden ? maskSecret(note.secretContent) : note.secretContent;
      revealBtn.textContent = hidden ? "Reveal" : "Hide";
    });
    secretRow.append(secretEl, revealBtn);
    info.append(titleEl, metaEl, secretRow);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-ghost";
    btn.textContent = "Inspect PQC";
    btn.addEventListener("click", () => inspectPqc(note));

    row.append(info, btn);
    notesListEl.append(row);
  }
}

function b64ToBytes(b64) {
  const binary = atob(b64);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function hexPreview(bytes, max = 32) {
  return [...bytes.slice(0, max)].map((byte) => byte.toString(16).padStart(2, "0")).join(" ");
}

function byteGrid(bytes, count = 32) {
  const grid = document.createElement("div");
  grid.className = "byte-grid";
  grid.setAttribute("aria-hidden", "true");
  [...bytes.slice(0, count)].forEach((byte) => {
    const cell = document.createElement("span");
    cell.className = "byte-cell";
    const shade = 28 + Math.round((byte / 255) * 52);
    cell.style.background = `hsl(198 38% ${shade}%)`;
    grid.append(cell);
  });
  return grid;
}

function fieldRow(label, value) {
  const tr = document.createElement("tr");
  const th = document.createElement("th");
  const td = document.createElement("td");
  th.textContent = label;
  td.textContent = value;
  tr.append(th, td);
  return tr;
}

async function inspectPqc(note) {
  activateTab("vault");
  const res = await callApi("GET", `/api/pqc/inspect/${note.id}`, { record: false });
  if (!res.ok) {
    const path = pathThrough("validation", "ownership");
    setPath({ ...path, summary: "X-Ray blocked. Only the note owner can inspect that ciphertext.", tone: "block" });
    xrayContentEl.className = "empty-state";
    xrayContentEl.textContent = "This identity cannot inspect that note. Switch to the owner and try again.";
    xrayActionsEl.classList.add("hidden");
    return;
  }

  currentXray = { note, db: res.data };
  const path = pathThrough("db");
  setPath({ ...path, summary: `X-Ray loaded for note #${note.id}. Owner view is plaintext; disk view is ciphertext.`, tone: "pass" });

  const kemBytes = b64ToBytes(res.data.dbKemCiphertext);
  const secretBytes = b64ToBytes(res.data.dbEncryptedSecret);
  const sigBytes = b64ToBytes(res.data.dbPqcSignature);
  const ivBytes = b64ToBytes(res.data.dbIv);

  xrayContentEl.className = "xray-stack";
  xrayContentEl.replaceChildren();

  const envelope = document.createElement("div");
  envelope.className = "envelope";

  const ownerCard = document.createElement("div");
  ownerCard.className = "xray-card owner";
  const ownerTitle = document.createElement("h3");
  ownerTitle.textContent = "Owner view, decrypted in memory";
  const ownerSecret = document.createElement("div");
  ownerSecret.className = "plain-secret";
  ownerSecret.textContent = note.secretContent;
  const ownerTable = document.createElement("table");
  ownerTable.className = "field-table";
  ownerTable.append(
    fieldRow("Note", `#${note.id}`),
    fieldRow("Owner", note.owner),
    fieldRow("Title", note.title)
  );
  ownerCard.append(ownerTitle, ownerSecret, ownerTable);

  const arrow = document.createElement("div");
  arrow.className = "envelope-arrow";
  arrow.setAttribute("aria-hidden", "true");
  arrow.textContent = "→";

  const diskCard = document.createElement("div");
  diskCard.className = "xray-card disk";
  const diskTitle = document.createElement("h3");
  diskTitle.textContent = "Database row, as stored";
  const diskTable = document.createElement("table");
  diskTable.className = "field-table";
  diskTable.append(
    fieldRow("KEM", `${res.data.kemAlgorithm} · ${kemBytes.length} bytes`),
    fieldRow("IV", `${ivBytes.length} bytes · ${hexPreview(ivBytes, 12)}`),
    fieldRow("Ciphertext", `${secretBytes.length} bytes`),
    fieldRow("Signature", `${res.data.dsaAlgorithm} · ${sigBytes.length} bytes`)
  );
  const hex = document.createElement("div");
  hex.className = "hex-line";
  hex.textContent = hexPreview(secretBytes, 48) + (secretBytes.length > 48 ? " …" : "");
  diskCard.append(diskTitle, byteGrid(secretBytes), hex, diskTable);

  envelope.append(ownerCard, arrow, diskCard);

  const steps = document.createElement("div");
  steps.className = "crypto-steps";
  [
    ["1. Encapsulate", "ML-KEM-768 wraps a fresh AES-256 key for this secret."],
    ["2. Encrypt", "AES-256-GCM seals the plaintext with a random 96-bit IV."],
    ["3. Sign", "ML-DSA-65 signs every column of the row except the signature itself."],
  ].forEach(([title, detail]) => {
    const step = document.createElement("div");
    step.className = "crypto-step";
    const strong = document.createElement("strong");
    strong.textContent = title;
    const span = document.createElement("span");
    span.textContent = detail;
    step.append(strong, span);
    steps.append(step);
  });

  xrayContentEl.append(envelope, steps);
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
    record: false,
  });

  verifyResultEl.classList.remove("hidden");
  if (res.data?.valid) {
    const path = pathThrough("pqc");
    setPath({ ...path, summary: "ML-DSA-65 signature matches the stored payload.", tone: "pass" });
    verifyResultEl.className = "callout callout-pass";
    verifyResultEl.textContent = "Valid. The post-quantum signature matches this database row.";
  } else {
    const path = pathThrough("ownership", "pqc");
    setPath({ ...path, summary: "ML-DSA-65 rejected the row after a 1-byte change.", tone: "block" });
    verifyResultEl.className = "callout callout-block";
    verifyResultEl.textContent = `Invalid. The signed payload was ${tamper ? "tampered by appending one byte" : "rejected"}. A one-byte change is enough to fail verification.`;
  }
}

function fingerprint(b64) {
  return `${b64.slice(0, 18)}…${b64.slice(-12)}`;
}

async function loadPqcKeys() {
  await ensureSignedIn(activeUser === "anonymous" ? "alice" : activeUser);
  const res = await fetch("/api/pqc/public-keys", {
    headers: { Authorization: `Bearer ${activeToken}` },
  });
  if (!res.ok) return;
  const data = await res.json();
  const kemBytes = b64ToBytes(data.mlKemPublicKeyBase64);
  const dsaBytes = b64ToBytes(data.mlDsaPublicKeyBase64);

  pqcKeysEl.className = "key-stack";
  pqcKeysEl.replaceChildren(
    keyCard(data.kemAlgorithm, kemBytes.length, fingerprint(data.mlKemPublicKeyBase64), "Used to wrap a fresh AES key for each secret."),
    keyCard(data.dsaAlgorithm, dsaBytes.length, fingerprint(data.mlDsaPublicKeyBase64), "Used to verify that a stored row was not altered.")
  );
}

function keyCard(algorithm, byteLength, print, detail) {
  const card = document.createElement("div");
  card.className = "key-card";
  const title = document.createElement("h3");
  title.textContent = algorithm;
  const meta = document.createElement("p");
  meta.className = "key-meta";
  meta.textContent = `${byteLength} byte public key · ${detail}`;
  const hex = document.createElement("div");
  hex.className = "hex-line";
  hex.textContent = print;
  card.append(title, meta, hex);
  return card;
}

syncNginxCopy();
bindTabs();
setPath({ summary: "Ready. Choose an identity or fire an exploit.", tone: "idle" });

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

document.getElementById("create-note-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  if (!form.reportValidity()) return;

  await ensureSignedIn(activeUser === "anonymous" ? "alice" : activeUser);
  const title = document.getElementById("note-title").value.trim();
  const secretContent = document.getElementById("note-secret").value.trim();
  const res = await callApi("POST", "/api/notes", { body: { title, secretContent }, record: false });
  if (res.ok) {
    const path = pathThrough("db");
    setPath({ ...path, summary: "Secret encrypted with ML-KEM-768 and signed with ML-DSA-65.", tone: "pass" });
    form.reset();
    await loadMyNotes();
  }
});
