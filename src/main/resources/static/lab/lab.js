"use strict";
/* Every result on this page comes from a real HTTP request. Verdicts are worked out from the
   response, so if a defence stops working the page says so. */

const PASSWORDS = { alice: "AliceStrongPass!2026", bob: "BobStrongPass!2026" };
const $ = (s, r = document) => r.querySelector(s);
const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n; };
const wait = ms => new Promise(r => setTimeout(r, ms));
const still = matchMedia("(prefers-reduced-motion: reduce)");

/* ---------- talking to the two APIs ---------- */
async function http(method, url, { body, token, headers = {} } = {}) {
  const h = { ...headers };
  if (url.startsWith("/lab/")) h["X-Attack-Lab"] = "1";
  if (token) h.Authorization = "Bearer " + token;
  if (body !== undefined) h["Content-Type"] = "application/json";
  const res = await fetch(url, { method, headers: h, cache: "no-store", body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let data = text;
  try { data = text ? JSON.parse(text) : null; } catch { /* plain text */ }
  return { status: res.status, ok: res.ok, data };
}
async function signIn(user) {
  const r = await http("POST", "/api/auth/token", { body: { username: user, password: PASSWORDS[user] } });
  if (!r.ok) throw new Error(`Could not sign in as ${user} (HTTP ${r.status}).`);
  return r.data;
}
const tokenFor = async user => (await signIn(user)).accessToken;
const brokenLogin = async (user, password) => (await http("POST", "/lab/broken/login", { body: { username: user, password } })).data;
const reset = () => http("POST", "/lab/support/reset");
async function makeNote(token, title, secretContent, headers) {
  const r = await http("POST", "/api/notes", { token, headers, body: { title, secretContent } });
  if (r.status !== 201) throw new Error(`Could not create the demo note (HTTP ${r.status}).`);
  return r.data;
}
const removeNote = (token, id) => http("DELETE", `/api/notes/${id}`, { token });

/* What a run returns: got = did the attacker win, say = headline, why = one line, req / res = what was sent and received */
const out = (got, say, why, req, res) => ({ got, say, why, req, res });
const status = r => `HTTP ${r.status}`;
const secrets = rows => Array.isArray(rows) ? rows.map(n => `${n.owner}: ${n.secretContent}`).join("\n") : show(rows);
function show(v) { return typeof v === "string" ? v : v == null ? "(empty reply)" : JSON.stringify(v, null, 2); }
const reply = r => `${status(r)}\n${show(r.data)}`;
const short = (s, n = 44) => s.length > n ? s.slice(0, n) + "…" : s;

const GATES = ["Sign-in", "Limits", "Input check", "Owner check"];

/* ---------- the attacks ---------- */
const ATTACKS = [
  { id: "open", group: "Who are you?", name: "No login", title: "Can a stranger read every note?",
    story: "The attacker has no account. They just open the address of the API.",
    stop: 0, fix: "Every address needs a login unless we open it on purpose.",
    broken: { code: `@GetMapping("/notes")\npublic List<...> listAll() {\n    return all notes;   // nobody asks who you are\n}`,
      async run() { await reset(); const r = await http("GET", "/lab/broken/notes"); const n = r.ok && r.data.length;
        return out(!!n, n ? `${n} secrets leaked` : "Nothing leaked", "No password was needed.", "GET /notes\n(no login)", `${status(r)}\n${secrets(r.data)}`); } },
    fixed: { code: `.requestMatchers(POST, "/api/auth/token").permitAll()\n.requestMatchers("/api/admin/**").hasRole("ADMIN")\n.anyRequest().authenticated()`,
      async run() { const r = await http("GET", "/api/notes"); 
        return out(r.ok, r.ok ? "Notes leaked" : "Turned away at the door", "Spring Security stops the request before our code runs.", "GET /api/notes\n(no login)", reply(r)); } } },

  { id: "guess", group: "Who are you?", name: "Password guessing", title: "How many passwords can a robot try?",
    story: "The attacker knows a username and tries common passwords, one after another.",
    stop: 1, fix: "Five wrong tries lock the account for 15 minutes, even if the guesses come from different computers.",
    broken: { code: `if (!expected.equals(login.password())) {\n    return 401;   // try again, as often as you like\n}`,
      async run() { const tries = ["123456", "password", "qwerty", "111111", "iloveyou", "sunshine", "dragon"], log = []; let win = false;
        for (const p of tries) { const r = await http("POST", "/lab/broken/login", { body: { username: "alice", password: p } }); log.push(`${p.padEnd(10)} ${r.ok ? "correct" : "wrong"}`); if (r.ok) { win = true; break; } }
        return out(win, win ? `Password found on try ${log.length}` : "Password not found", "Nothing slows the robot down.", "POST /login\nalice + a list of common passwords", log.join("\n")); } },
    fixed: { code: `loginAttemptService.checkAllowed(username);\n...\nif (recentFailures.size() >= maxAttempts) {\n    lockedUntil = now.plus(lockDuration);\n}`,
      async run() { const user = "lab-target-" + Math.random().toString(36).slice(2, 8), log = []; let locked = 0, win = false, last;
        for (let i = 1; i <= 7; i++) { last = await http("POST", "/api/auth/token", { body: { username: user, password: "guess-" + i } }); win ||= last.ok; if (last.status === 429 && !locked) locked = i; log.push(`try ${i}   HTTP ${last.status}   ${last.status === 429 ? "locked" : "wrong"}`); }
        const mins = last.data?.retryAfterSeconds ? Math.ceil(last.data.retryAfterSeconds / 60) : null;
        return out(win || !locked, locked ? `Locked out on try ${locked}` : "Never locked out", mins ? `The next guess has to wait ${mins} minutes.` : "The robot can keep going.", "POST /api/auth/token\na made-up username + 7 guesses", log.join("\n")); } } },

  { id: "logout", group: "Who are you?", name: "Stolen login", title: "Does logging out really log you out?",
    story: "The attacker copied Bob's login token earlier. Bob now presses Log out.",
    stop: 0, fix: "Every token has an ID. Logging out puts that ID on a blocked list.",
    broken: { code: `@PostMapping("/logout")\npublic void logout() {\n    // the browser forgets the token, the server does not\n}`,
      async run() { await reset(); const t = (await brokenLogin("bob", "football")).accessToken; await http("POST", "/lab/broken/logout", { token: t }); const r = await http("POST", "/lab/broken/notes/export", { token: t });
        return out(r.ok, r.ok ? "The old token still works" : "The old token is dead", "Bob thinks he is safe. He is not.", "1. Bob logs out\n2. Attacker uses Bob's old token", `${status(r)}\n${r.ok ? secrets(r.data) : show(r.data)}`); } },
    fixed: { code: `tokenRevocationService.revoke(jwt.getId(), jwt.getExpiresAt());\n\nif (revocationService.isRevoked(token.getId())) {\n    return failure(REVOKED_ERROR);\n}`,
      async run() { const t = await tokenFor("bob"); const before = await http("GET", "/api/notes", { token: t }); const o = await http("POST", "/api/auth/logout", { token: t }); const r = await http("GET", "/api/notes", { token: t });
        return out(r.ok, r.ok ? "The old token still works" : "The old token is dead", "The server remembers which tokens were logged out.", "1. Bob logs out\n2. Attacker uses Bob's old token", `before logout   HTTP ${before.status}\nlogout          HTTP ${o.status}\nafter logout    HTTP ${r.status}`); } } },

  { id: "refresh", group: "Who are you?", name: "Copied refresh token", title: "What if someone copies your long-lived token?",
    story: "A refresh token keeps you signed in for days. The attacker made a copy of Bob's.",
    stop: 0, fix: "Each refresh token works once. If a used one comes back, that whole login is cancelled.",
    broken: { code: `String user = userByRefreshToken.get(refreshToken);\nreturn newToken(user);   // same token, forever, for everyone`,
      async run() { const { refreshToken } = await brokenLogin("bob", "football"); const go = () => http("POST", "/lab/broken/refresh", { body: { refreshToken } }); const a = await go(), b = await go(), c = await go();
        return out(b.ok, b.ok ? "Attacker stays signed in as Bob" : "The copy was refused", "Both people hold a working key, and nobody notices.", "Bob, then the attacker, use the same refresh token", `Bob         HTTP ${a.status}\nattacker    HTTP ${b.status}\nattacker    HTTP ${c.status}`); } },
    fixed: { code: `if (stored.used) {\n    revokeFamily(stored.familyId);   // someone has a copy\n    throw new InvalidRefreshTokenException(...);\n}\nstored.used = true;`,
      async run() { const first = (await signIn("bob")).refreshToken; const go = t => http("POST", "/api/auth/refresh", { body: { refreshToken: t } }); const a = await go(first), b = await go(first), c = await go(a.data.refreshToken);
        return out(b.ok || c.ok, b.ok ? "The copy worked" : c.ok ? "The login was not cancelled" : "Copy spotted, login cancelled", "Bob signs in again with his password. The attacker cannot.", "Bob, then the attacker, use the same refresh token", `Bob                    HTTP ${a.status}\nattacker, same token   HTTP ${b.status}\nBob's newer token      HTTP ${c.status}, cancelled for safety`); } } },

  { id: "mfa", group: "Who are you?", name: "Export everything", title: "Is one stolen login enough to take it all?",
    story: "The attacker is inside Bob's session and asks to export every secret.",
    gates: ["Sign-in", "Limits", "Input check", "Phone code"], stop: 3, fix: "Dangerous actions ask for a fresh code from your phone, and each code works once.",
    broken: { code: `if (user == null) return 401;\nreturn everySecretOf(user);   // a login is all it takes`,
      async run() { await reset(); const t = (await brokenLogin("bob", "football")).accessToken; const r = await http("POST", "/lab/broken/notes/export", { token: t });
        return out(r.ok, r.ok ? "Everything exported" : "Export refused", "One stolen token opened the whole vault.", "POST /notes/export\nwith Bob's stolen token", `${status(r)}\n${secrets(r.data)}`); } },
    fixed: { code: `if (!totpService.verifyCode(user, stepUpCode)) {\n    throw new StepUpRequiredException(...);\n}`,
      async run() { const t = await tokenFor("bob"); const bad = await http("POST", "/api/notes/export", { token: t }); const phone = (await http("GET", "/lab/support/phone")).data; const good = await http("POST", "/api/notes/export", { token: t, headers: { "X-Step-Up-Code": phone.code } });
        return out(bad.ok, bad.ok ? "Everything exported" : "No phone, no export", good.ok ? "The real Bob reads the code from his phone and gets in." : "That phone code was already used once. Wait for the next one to see Bob get in.", "POST /api/notes/export\nwith Bob's stolen token", `attacker, no code           HTTP ${bad.status}\nBob, phone code ${phone.code}     HTTP ${good.status}`); } } },

  { id: "idor", group: "What may you do?", name: "Change the number", title: "Can Alice open Bob's note by changing a number?",
    story: "Alice is a normal user. Her note is number 1, so she tries another number in the address.",
    stop: 3, fix: "We search by note number and owner together. Someone else's note looks like it does not exist.",
    broken: { code: `"SELECT ... FROM lab_notes WHERE id = ?"\n// whose note is it? nobody checks`,
      async run() { await reset(); const r = await http("GET", "/lab/broken/notes/2"); 
        return out(r.ok, r.ok ? "Alice is reading Bob's note" : "Note not shown", "Changing 1 to 2 was the whole attack.", "GET /notes/2\nas Alice", reply(r)); } },
    fixed: { code: `repository.findByIdAndOwner(id, jwt.getSubject())\n    .orElseThrow(() -> new ResourceNotFoundException(...));`,
      async run() { const bob = await tokenFor("bob"), note = (await http("GET", "/api/notes", { token: bob })).data[0]; if (!note) throw new Error("Bob has no note to attack. Restart the app."); const r = await http("GET", `/api/notes/${note.id}`, { token: await tokenFor("alice") });
        return out(r.ok, r.ok ? "Alice is reading Bob's note" : "Not found", "Alice cannot even tell that the note exists.", `GET /api/notes/${note.id}\nas Alice. The note is real and belongs to Bob`, reply(r)); } } },

  { id: "mass", group: "What may you do?", name: "Extra fields", title: "Can you make yourself the admin?",
    story: "The form only asks for a title and a secret. The attacker adds two extra fields.",
    stop: 2, fix: "The request can only carry a title and a secret. The owner always comes from the login.",
    broken: { code: `create(@RequestBody NewNote note)\n// NewNote(owner, title, secretContent, adminOnly)\n// the caller fills in all four`,
      async run() { await reset(); const r = await http("POST", "/lab/broken/notes", { body: { owner: "admin", title: "Lab extra fields", secretContent: "x", adminOnly: true } }); const win = r.data?.owner === "admin";
        return out(win, win ? "Saved as the admin's note" : "Extra fields ignored", "The server believed whatever it was told.", `POST /notes\n{ "title": "...", "owner": "admin", "adminOnly": true }`, reply(r)); } },
    fixed: { code: `public record CreateNoteRequest(\n    String title,\n    String secretContent) {}\n\nnotes.create(jwt.getSubject(), ...)`,
      async run() { const t = await tokenFor("alice"); const r = await http("POST", "/api/notes", { token: t, body: { owner: "admin", title: "Lab extra fields", secretContent: "x", adminOnly: true } }); if (r.data?.id) await removeNote(t, r.data.id); const win = r.data?.owner !== "alice";
        return out(win, win ? "The owner was changed" : "Still just Alice", "The two extra fields were dropped.", `POST /api/notes\n{ "title": "...", "owner": "admin", "adminOnly": true }`, `${status(r)}\n${show({ id: r.data?.id, owner: r.data?.owner, title: r.data?.title })}`); } } },

  { id: "sqli", group: "What do you send?", name: "SQL injection", title: "Can a search box empty the database?",
    story: "Alice may only search her own notes. The attacker types a piece of SQL instead of a word.",
    input: { label: "Typed in the search box", value: "' OR 1=1 --" },
    stop: 2, fix: "The search text travels separately from the SQL, so it is only ever text.",
    broken: { code: `String sql = "SELECT ... WHERE owner = 'alice'"\n    + " AND title LIKE '%" + q + "%'";`,
      async run(q) { await reset(); const r = await http("GET", "/lab/broken/notes/search?q=" + encodeURIComponent(q)); const others = Array.isArray(r.data) ? r.data.filter(n => n.owner !== "alice").length : 0;
        return out(others > 0, others ? "Everyone's secrets came out" : "No one else's notes came out", others ? "The database ran the attacker's text as a command." : "Try the original text again to see the leak.", `WHERE owner = 'alice'\nAND title LIKE '%${q}%'`, `${status(r)}\n${Array.isArray(r.data) ? secrets(r.data) || "(no notes)" : "The database rejected this SQL."}`); } },
    fixed: { code: `Page<VaultNote> findByOwnerAndTitleContainingIgnoreCase(\n    String owner, String title, Pageable page);`,
      async run(q) { const r = await http("GET", "/api/notes/search?q=" + encodeURIComponent(q), { token: await tokenFor("alice") }); const others = Array.isArray(r.data) ? r.data.filter(n => n.owner !== "alice").length : 0;
        return out(others > 0, others ? "Other people's notes came out" : `${Array.isArray(r.data) ? r.data.length : 0} of Alice's notes match`, "The database looked for a title containing exactly that text.", `WHERE owner = ? AND title LIKE ?\n1: alice\n2: %${q}%`, `${status(r)}\n${Array.isArray(r.data) ? secrets(r.data) || "(no notes)" : show(r.data)}`); } } },

  { id: "errors", group: "What do you send?", name: "Chatty errors", title: "Do your errors help the attacker?",
    story: "The attacker asks for a note that does not exist and reads the error message.",
    gates: ["Sign-in", "Limits", "Input check", "Error filter"], stop: 3, fix: "The caller gets a short, plain error. The details stay in our own log.",
    broken: { code: `body.put("exception", ex.getClass().getName());\nbody.put("message", ... + ex.getMessage());\nbody.put("trace", ex.getStackTrace());`,
      async run() { const r = await http("GET", "/lab/broken/notes/999"), win = /lab_notes|Exception/.test(show(r.data));
        return out(win, win ? "Table and class names exposed" : "Nothing useful exposed", "This is a free map of the system.", "GET /notes/999", reply(r)); } },
    fixed: { code: `ProblemDetail.forStatusAndDetail(\n    NOT_FOUND, "Requested resource was not found");`,
      async run() { const r = await http("GET", "/api/notes/99999999", { token: await tokenFor("alice") }), win = /Exception|vault_notes|\bat |trace/.test(show(r.data));
        return out(win, win ? "Internal details exposed" : "A polite, empty answer", "True, but useless to an attacker.", "GET /api/notes/99999999\nas Alice", reply(r)); } } },

  { id: "flood", group: "What do you send?", name: "Ask for too much", title: "Can one request keep the server busy?",
    story: "The attacker asks for 300,000 notes at once, and can repeat it all day.",
    stop: 1, fix: "One page holds at most 50 notes. Bigger requests are refused before any work starts.",
    broken: { code: `for (int i = 0; i < size; i++) {\n    loaded.add(row);   // the caller chose size\n}`,
      async run() { const r = await http("GET", "/lab/broken/report?size=300000"), n = r.data?.rowsLoaded ?? 0, win = n > 50;
        return out(win, win ? `${n.toLocaleString("en")} rows loaded` : "Request refused", win ? `${(r.data.bytesBuilt / 1e6).toFixed(0)} MB built in memory for one caller.` : "", "GET /report?size=300000", reply(r)); } },
    fixed: { code: `@RequestParam(defaultValue = "20")\n@Min(1) @Max(50) int size`,
      async run() { const r = await http("GET", "/api/notes?size=300000", { token: await tokenFor("alice") });
        return out(r.ok, r.ok ? "The server did the work" : "Refused before any work", "No database call and no decryption.", "GET /api/notes?size=300000\nas Alice", reply(r)); } } },

  { id: "twice", group: "What do you send?", name: "Double tap", title: "What if the same request arrives twice?",
    story: "The network is slow, so the app sends the same request again. Imagine it was a payment.",
    stop: 1, fix: "The app sends a unique key with each action. The same key never does the work twice.",
    broken: { code: `INSERT INTO lab_notes ...   // every arrival is saved`,
      async run() { await reset(); const go = () => http("POST", "/lab/broken/notes", { body: { owner: "alice", title: "Lab payment", secretContent: "500 taka", adminOnly: false } }); const a = await go(), b = await go(), win = a.data.id !== b.data.id;
        return out(win, win ? "Paid twice" : "Paid once", "Two arrivals became two records.", "POST /notes   (first try)\nPOST /notes   (same request again)", `first    HTTP ${a.status}   record ${a.data.id}\nsecond   HTTP ${b.status}   record ${b.data.id}`); } },
    fixed: { code: `if (existing != null) {\n    return new ExecutionResult<>(existing.response(), true);\n}`,
      async run() { const t = await tokenFor("alice"), key = { "Idempotency-Key": "lab-" + Date.now() }; const a = await makeNote(t, "Lab payment", "500 taka", key), b = await makeNote(t, "Lab payment", "500 taka", key), win = a.id !== b.id; for (const id of new Set([a.id, b.id])) await removeNote(t, id);
        return out(win, win ? "Paid twice" : "Paid once", "The second reply is a copy of the first.", `POST /api/notes   (first try)\nPOST /api/notes   (same request again)\nIdempotency-Key: ${key["Idempotency-Key"]}`, `first    record ${a.id}\nsecond   record ${b.id}`); } } },

  { id: "ssrf", group: "What do you send?", name: "Trick the server", title: "Can your server be sent to open a secret door?",
    story: "The app asks for a web address to notify. The attacker gives an internal address only the server can reach.",
    stop: 2, fix: "Only approved partner addresses are allowed, and never one that points inside our network.",
    broken: { code: `client.send(HttpRequest.newBuilder(target).build(), ...);\n// opens whatever address it was given`,
      async run() { const url = inside(), r = await http("GET", "/lab/broken/webhook?url=" + encodeURIComponent(url)), win = r.ok && /secretAccessKey/.test(show(r.data));
        return out(win, win ? "Cloud keys handed over" : "Nothing handed over", "The server fetched its own secrets for the attacker. These keys are fake.", `webhook address:\n${url}`, reply(r)); } },
    fixed: { code: `if (!"https".equalsIgnoreCase(uri.getScheme())) block();\nif (!allowedHosts.contains(host)) block();\nif (isBlockedAddress(address)) block();`,
      async run() { const url = inside(), r = await http("POST", "/api/webhooks/validate", { token: await tokenFor("alice"), body: { targetUrl: url, eventType: "note.created" } });
        return out(r.ok, r.ok ? "Address accepted" : "Address refused", "The server never makes the call.", `webhook address:\n${url}`, reply(r)); } } },

  { id: "logs", group: "What gets left behind?", name: "Poisoned logs", title: "Can an attacker write in your log?",
    story: "The attacker logs in with a strange username. It hides a new line and a stolen token.",
    gates: ["Sign-in", "Limits", "Input check", "Log filter"], stop: 3, fix: "Log messages are cleaned first: line breaks are shown as text and secrets are hidden.",
    broken: { code: `log.info("Login failed for user=" + username);`,
      async run() { const r = await http("POST", "/lab/support/log", { body: { username: POISON } }), win = r.data.raw.includes("\n");
        return out(win, win ? "A fake line is in the log" : "The log is clean", "It looks like the admin signed in, and a password is readable.", "username:\nbob⏎INFO  Login OK for user=admin password=hunter2", r.data.raw); } },
    fixed: { code: `result.replace("\\n", " \\\\n ");\nKV_SECRET_PATTERN.matcher(result)\n    .replaceAll("$1[REDACTED]");`,
      async run() { const r = await http("POST", "/lab/support/log", { body: { username: POISON } }), win = r.data.filtered.includes("\n") || r.data.filtered.includes("hunter2");
        return out(win, win ? "The filter missed something" : "One line, password hidden", "The trick is now easy to spot.", "username:\nbob⏎INFO  Login OK for user=admin password=hunter2", r.data.filtered); } } },

  { id: "backup", group: "Ready for quantum computers", name: "Stolen backup", title: "What does a thief see in your database?",
    story: "The attacker skips the API and steals a copy of the database. They can keep it for years and wait for a quantum computer.",
    direct: true, vault: "Encrypted", stop: "vault", fix: "Each secret is locked with its own AES-256 key, and ML-KEM-768 protects that key. Both are designed to resist quantum computers.",
    broken: { code: `secret_content VARCHAR(2000)   -- saved as plain text`,
      async run() { await reset(); const r = await http("GET", "/lab/broken/notes"), row = r.data[0], win = /^[\x20-\x7e]{1,60}$/.test(row.secretContent) && row.secretContent.includes("-");
        return out(win, win ? "Readable straight away" : "Not readable", "No code-breaking needed.", "the stolen database row", show(row)); } },
    fixed: { code: `encapsulator.encapsulate(0, 32, "AES");   // ML-KEM-768\ncipher.init(ENCRYPT_MODE, aesKey, ...);    // AES-256-GCM`,
      async run() { const t = await tokenFor("alice"), n = await makeNote(t, "Lab stolen backup", "my-real-secret"), r = await http("GET", `/api/pqc/inspect/${n.id}`, { token: t }), d = r.data; await removeNote(t, n.id); const win = show(d).includes("my-real-secret") || !r.ok;
        return out(win, win ? "The secret is visible" : "Only noise", "The secret was “my-real-secret”. You cannot find it here.", "the stolen database row", show({ owner: d.owner, title: d.title, lockedKey: short(d.dbKemCiphertext), secret: d.dbEncryptedSecret, signature: short(d.dbPqcSignature) })); } } },

  { id: "tamper", group: "Ready for quantum computers", name: "Edited record", title: "Would you notice a changed record?",
    story: "The attacker can write to the database. They quietly change who a payment goes to.",
    direct: true, vault: "Signed", stop: "vault", fix: "Every record is signed with ML-DSA-65. Change one letter and the signature no longer matches.",
    broken: { code: `UPDATE lab_notes SET title = 'Lab pay Attacker'\n-- nothing checks this row again`,
      async run() { await reset(); const n = (await http("POST", "/lab/broken/notes", { body: { owner: "alice", title: "Lab pay Rahim", secretContent: "500 taka", adminOnly: false } })).data; await http("POST", `/lab/broken/notes/${n.id}/tamper?title=${encodeURIComponent("Lab pay Attacker")}`); const r = await http("GET", `/lab/broken/notes/${n.id}`), win = r.ok && r.data.title === "Lab pay Attacker";
        return out(win, win ? "Nobody noticed" : "The change was caught", "The app shows the changed record as if it were real.", "in the database:\nLab pay Rahim → Lab pay Attacker", reply(r)); } },
    fixed: { code: `if (!pqc.verify(note.integrityPayload(),\n                note.getPqcSignature())) {\n    return NoteResponse.tampered(note);\n}`,
      async run() { const t = await tokenFor("alice"), n = await makeNote(t, "Lab pay Rahim", "500 taka"); try { const c = await http("POST", `/lab/support/tamper/${n.id}?title=${encodeURIComponent("Lab pay Attacker")}`); if (!c.ok) throw new Error(`Could not change the database row (HTTP ${c.status}).`); const rows = (await http("GET", "/api/notes?size=50", { token: t })).data, row = rows.find(x => x.id === n.id); if (!row) throw new Error("The demo note is past the first page. Restart the app."); const win = row.integrityVerified !== false;
        return out(win, win ? "Nobody noticed" : "Caught: signature does not match", "The record is flagged and its secret is held back.", "in the database:\nLab pay Rahim → Lab pay Attacker", show({ title: row.title, integrityVerified: row.integrityVerified, secretContent: row.secretContent })); } finally { await removeNote(t, n.id); } } } },
];
const POISON = "bob\nINFO  Login OK for user=admin password=hunter2";
const inside = () => `http://127.0.0.1:${location.port || 80}/lab/internal/cloud-credentials`;

/* ---------- drawing ---------- */
const X = [150, 252, 354, 456], VX = 556, Y = 118;
function drawing(a, side) {
  const broken = side === "broken", gates = a.gates || GATES;
  const walls = gates.map((g, i) => {
    const words = g.split(" "), off = words.length > 1 ? 0 : 20;
    return `<line class="wall ${broken ? "gone" : ""}" x1="${X[i]}" x2="${X[i]}" y1="66" y2="170"/>` + words.map((w, k) => `<text class="${broken ? "mut" : ""}" x="${X[i]}" y="${off + 28 + k * 20}" text-anchor="middle">${w}</text>`).join("");
  }).join("");
  return `<svg viewBox="0 0 680 196" role="img" aria-label="${broken ? "No checks between the attacker and the vault" : "Checks between the attacker and the vault"}">
  <circle class="ln" cx="42" cy="98" r="12"/><path class="ln" d="M20 142c0-32 44-32 44 0"/><text x="42" y="172" text-anchor="middle">Attacker</text>
  ${walls}
  <rect class="vault ${broken ? "open" : ""}" x="${VX}" y="66" width="104" height="104"/><circle class="ln" cx="${VX + 52}" cy="${Y}" r="17"/><path class="ln" d="M${VX + 52} ${Y - 26}v52M${VX + 26} ${Y}h52"/>
  <text x="${VX + 52}" y="48" text-anchor="middle">${!broken && a.vault ? a.vault : "Vault"}</text>
  <g class="shot"></g></svg>`;
}
async function shoot(svg, a, side, got) {
  const g = $(".shot", svg); g.replaceChildren();
  const stop = got ? null : a.stop, ns = "http://www.w3.org/2000/svg";
  const endX = stop === null ? VX + 36 : stop === "vault" ? VX - 5 : X[stop] - 5;
  const d = a.direct ? `M88 ${Y}V186H${VX - 26}V${Y}H${endX}` : `M72 ${Y}H${endX}`;
  const p = document.createElementNS(ns, "path"); p.setAttribute("d", d); p.setAttribute("class", "ray"); g.append(p);
  if (!still.matches) {
    const n = p.getTotalLength(), ms = 250 + n * 1.5; p.style.strokeDasharray = n;
    await p.animate([{ strokeDashoffset: n }, { strokeDashoffset: 0 }], { duration: ms, easing: "linear" }).finished; p.style.strokeDasharray = "";
  }
  const m = document.createElementNS(ns, "g");
  m.innerHTML = got ? `<path class="hit" d="M${endX - 4} ${Y - 14}l22 14l-22 14z"/>` : `<path class="ray" d="M${endX - 22} ${Y - 14}l18 28M${endX - 4} ${Y - 14}l-18 28"/>`;
  g.append(m);
}

/* ---------- page ---------- */
const results = {}; let current = 0, busy = false;
const saved = k => { try { return localStorage.getItem(k); } catch { return null; } };

function buildList() {
  const list = $("#list"); let group;
  ATTACKS.forEach((a, i) => {
    const li = el("li");
    if (a.group !== group) li.append(el("h2", { textContent: group = a.group }));
    const b = el("button", { type: "button", onclick: () => open(i) }, el("span", { textContent: a.name }), el("span", { className: "tick" }));
    b.dataset.i = i; li.append(b); list.append(li);
  });
  const b = el("button", { type: "button", className: "score", textContent: "Scorecard", onclick: () => open(ATTACKS.length) }); b.dataset.i = ATTACKS.length; list.append(el("li", {}, b));
}
function mark() {
  document.querySelectorAll("#list button").forEach(b => {
    b.toggleAttribute("aria-current", +b.dataset.i === current); if (+b.dataset.i === current) b.setAttribute("aria-current", "page");
    const a = ATTACKS[b.dataset.i], r = a && results[a.id]; if (a) $(".tick", b).textContent = r?.broken && r?.fixed ? "done" : "";
  });
}
function sideView(a, side) {
  const broken = side === "broken", s = el("section", { className: "side " + side });
  const btn = el("button", { type: "button", className: "btn " + (broken ? "attack" : ""), textContent: "Attack" });
  btn.setAttribute("aria-label", broken ? "Attack the broken version" : "Attack the fixed version"); btn.onclick = () => attack(side);
  s.append(el("div", { className: "bar" }, el("h3", { textContent: broken ? "Broken version" : "Fixed version" }), btn));
  s.append(el("figure", { innerHTML: drawing(a, side) }));
  const v = el("div", { className: "verdict" }, el("p", { className: "idle", textContent: broken ? "Press Attack to send a real request." : "Send the same attack here." })); v.setAttribute("aria-live", "polite");
  s.append(v, el("div", { className: "wire" }));
  s.append(el("details", { className: "code", open: saved("code") === "1", ontoggle: e => { try { localStorage.setItem("code", e.target.open ? "1" : "0"); } catch { /* fine */ } } }, el("summary", { textContent: broken ? "The mistake" : "The fix in code" }), el("pre", { textContent: a[side].code })));
  return s;
}
function open(i, focus = true) {
  if (busy) return; current = (i + ATTACKS.length + 1) % (ATTACKS.length + 1);
  const main = $("#main"), box = el("div", { className: "in" }), a = ATTACKS[current]; mark(); location.hash = a ? a.id : "scorecard";
  if (!a) { scorecard(box); main.replaceChildren(box); if (focus) main.focus(); return; }
  const nav = el("div", { className: "steps" }, el("button", { type: "button", className: "btn quiet", textContent: "Back", onclick: () => open(current - 1) }), el("button", { type: "button", className: "btn quiet", textContent: "Next", onclick: () => open(current + 1) }));
  box.append(el("div", { className: "head" }, el("h2", { textContent: a.title }), el("p", { className: "story", textContent: a.story }), nav));
  if (a.input) { const f = el("input", { value: a.input.value, id: "payload", maxLength: 90, spellcheck: false, autocomplete: "off" }); const l = el("label", { textContent: a.input.label, htmlFor: "payload" }); box.append(el("div", { className: "payload" }, l, f, el("button", { type: "button", className: "btn quiet", textContent: "Use the original", onclick: () => { f.value = a.input.value; } }))); }
  box.append(el("div", { className: "pair" }, sideView(a, "broken"), sideView(a, "fixed")));
  const fix = el("p", { className: "fix", hidden: true }); fix.append(el("b", { textContent: "What we changed: " }), a.fix); box.append(fix);
  main.replaceChildren(box); if (focus) main.focus(); scrollTo(0, 0);
}
async function attack(side) {
  const a = ATTACKS[current]; if (!a || busy) return; busy = true;
  const s = $(".side." + side), v = $(".verdict", s), w = $(".wire", s); document.querySelectorAll(".bar .btn").forEach(b => { b.disabled = true; });
  v.className = "verdict"; v.replaceChildren(el("p", { className: "idle", textContent: "Sending the attack…" })); w.replaceChildren(); $(".shot", s).replaceChildren();
  try {
    const r = await a[side].run($("#payload")?.value); await shoot($("svg", s), a, side, r.got);
    v.classList.toggle("bad", r.got); v.replaceChildren(el("b", { textContent: r.say }), el("p", { textContent: r.why }));
    w.replaceChildren(el("h4", { textContent: a.id === "sqli" ? "What the database was asked" : "What the attacker sent" }), el("pre", { textContent: r.req }), el("h4", { textContent: a.id === "logs" ? "What the log shows" : a.id === "backup" ? "What the thief sees" : "What came back" }), el("pre", { textContent: r.res }));
    (results[a.id] ||= {})[side] = r; if (side === "fixed") $(".fix").hidden = false;
  } catch (e) { failed(v, e); }
  document.querySelectorAll(".bar .btn").forEach(b => { b.disabled = false; }); busy = false; mark();
}
function failed(v, e) {
  const off = e instanceof TypeError && /fetch|network|load/i.test(e.message);
  v.replaceChildren(el("b", { textContent: "The attack could not run" }), el("p", { textContent: off ? "The app is not answering. Check that it is still running with the lab profile." : e.message }));
}
function scorecard(box) {
  const run = el("button", { type: "button", className: "btn attack", textContent: "Run every attack", onclick: () => all(run) });
  box.append(el("div", { className: "head" }, el("h2", { textContent: "Same attacks, two results" }), el("p", { className: "story", textContent: `All ${ATTACKS.length} attacks against the broken version and the fixed version.` }), el("div", { className: "steps" }, run)));
  const body = el("tbody"); box.append(el("table", {}, el("thead", {}, el("tr", {}, ...["Attack", "Broken version", "Fixed version"].map(t => el("th", { textContent: t, scope: "col" })))), body));
  ATTACKS.forEach(a => { const tr = el("tr", {}, el("td", { textContent: a.name }), el("td"), el("td")); tr.dataset.id = a.id; body.append(tr); fill(tr, a); });
}
function fill(tr, a) { ["broken", "fixed"].forEach((side, k) => { const r = results[a.id]?.[side], td = tr.children[k + 1]; td.textContent = r ? r.say : "Not run yet"; td.className = r ? (r.got ? "bad" : "good") : "idle"; }); }
async function all(btn) {
  if (busy) return; busy = true; btn.disabled = true;
  for (const a of ATTACKS) { const tr = $(`tr[data-id=${a.id}]`); results[a.id] = {};
    for (const side of ["broken", "fixed"]) { try { results[a.id][side] = await a[side].run(a.input?.value); } catch (e) { results[a.id][side] = { got: side === "fixed", say: "Could not run: " + e.message }; } fill(tr, a); await wait(still.matches ? 0 : 120); } }
  busy = false; btn.disabled = false; mark();
}
function theme(dark) { document.documentElement.dataset.theme = dark ? "dark" : "light"; $("#theme").textContent = dark ? "Paper mode" : "Blueprint mode"; try { localStorage.setItem("theme", dark ? "dark" : "light"); } catch { /* fine */ } }
$("#theme").onclick = () => theme(document.documentElement.dataset.theme !== "dark");
addEventListener("keydown", e => {
  if (e.target.matches("input") || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === "ArrowRight") open(current + 1); else if (e.key === "ArrowLeft") open(current - 1);
  else if (e.key === "1") attack("broken"); else if (e.key === "2") attack("fixed");
});
theme(saved("theme") === "dark"); buildList();
open(Math.max(0, location.hash === "#scorecard" ? ATTACKS.length : ATTACKS.findIndex(a => "#" + a.id === location.hash)), false);
