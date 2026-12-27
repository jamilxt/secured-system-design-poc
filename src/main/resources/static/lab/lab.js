"use strict";
/* Every result on this page comes from a real HTTP request. Verdicts are worked out from the
   response, so if a defence stops working the page says so. */

const PASSWORDS = { alice: "AliceStrongPass!2026", bob: "BobStrongPass!2026" };
const $ = (s, r = document) => r.querySelector(s);
const el = (tag, props = {}, ...kids) => { const n = Object.assign(document.createElement(tag), props); n.append(...kids); return n; };
const wait = ms => new Promise(r => setTimeout(r, ms));
const still = matchMedia("(prefers-reduced-motion: reduce)");

/* ---------- talking to the two APIs ---------- */
async function http(method, url, { body, token, headers = {}, errorExpected = false } = {}) {
  const h = { ...headers };
  if (url.startsWith("/lab/")) h["X-Attack-Lab"] = "1";
  if (token) h.Authorization = "Bearer " + token;
  if (body !== undefined) h["Content-Type"] = "application/json";
  const res = await fetch(url, { method, headers: h, cache: "no-store", body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  let data = text;
  try { data = text ? JSON.parse(text) : null; } catch { /* plain text */ }
  // A crash in the lab itself must never look like a blocked attack
  if (url.startsWith("/lab/") && res.status >= 500 && !errorExpected) throw new Error(`The lab itself failed (HTTP ${res.status}). Check the app's log.`);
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
      async run(q) { await reset(); const r = await http("GET", "/lab/broken/notes/search?q=" + encodeURIComponent(q), { errorExpected: true }); const others = Array.isArray(r.data) ? r.data.filter(n => n.owner !== "alice").length : 0;
        return out(others > 0, others ? "Everyone's secrets came out" : "No one else's notes came out", others ? "The database ran the attacker's text as a command." : "Try the original text again to see the leak.", `WHERE owner = 'alice'\nAND title LIKE '%${q}%'`, `${status(r)}\n${Array.isArray(r.data) ? secrets(r.data) || "(no notes)" : "The database rejected this SQL."}`); } },
    fixed: { code: `Page<VaultNote> findByOwnerAndTitleContainingIgnoreCase(\n    String owner, String title, Pageable page);`,
      async run(q) { const r = await http("GET", "/api/notes/search?q=" + encodeURIComponent(q), { token: await tokenFor("alice") }); const others = Array.isArray(r.data) ? r.data.filter(n => n.owner !== "alice").length : 0;
        return out(others > 0, others ? "Other people's notes came out" : `${Array.isArray(r.data) ? r.data.length : 0} of Alice's notes match`, "The database looked for a title containing exactly that text.", `WHERE owner = ? AND title LIKE ?\n1: alice\n2: %${q}%`, `${status(r)}\n${Array.isArray(r.data) ? secrets(r.data) || "(no notes)" : show(r.data)}`); } } },

  { id: "errors", group: "What do you send?", name: "Chatty errors", title: "Do your errors help the attacker?",
    story: "The attacker asks for a note that does not exist and reads the error message.",
    gates: ["Sign-in", "Limits", "Input check", "Error filter"], stop: 3, fix: "The caller gets a short, plain error. The details stay in our own log.",
    broken: { code: `body.put("exception", ex.getClass().getName());\nbody.put("message", ... + ex.getMessage());\nbody.put("trace", ex.getStackTrace());`,
      async run() { const r = await http("GET", "/lab/broken/notes/999", { errorExpected: true }), win = /lab_notes|Exception/.test(show(r.data));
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

/* ---------- the story: one app, attacked step by step, one layer of protection at a time ---------- */
const LAYERS = [
  { id: "login", name: "Login", says: "Who are you?" },
  { id: "owner", name: "Ownership", says: "Is this yours?" },
  { id: "input", name: "Input rules", says: "Is this safe to use?" },
  { id: "limits", name: "Limits", says: "Is this too much?" },
  { id: "proof", name: "Extra proof", says: "Is it really you?" },
  { id: "data", name: "Safe data", says: "What if they get in?" },
];
/* core steps make up the short story */
const STORY = [
  { id: "open", layer: "login", core: true, api: "GET /api/notes", scene: "We just launched. Alice, Bob and the admin saved their first secrets. Then a stranger finds the address of our API and opens it. They have no account." },
  { id: "guess", layer: "login", core: true, api: "POST /api/auth/token", hook: "Everyone needs a password now. Can a robot guess it?", scene: "The stranger cannot get in without a password. So they take Alice's username and let a robot try common passwords." },
  { id: "logout", layer: "login", api: "POST /api/auth/logout", hook: "What if someone copied your login?", scene: "Bob used a shared computer, and someone copied his login token. Bob presses Log out and feels safe." },
  { id: "idor", layer: "owner", core: true, api: "GET /api/notes/{id}", hook: "Is a login enough?", scene: "Now the attacker is one of our own users. Alice signs in properly. Her note is number 1, so she asks for number 2." },
  { id: "mass", layer: "owner", api: "POST /api/notes", hook: "Alice cannot read Bob's notes. Can she write as the admin?", scene: "Our form only asks for a title and a secret. Alice adds two extra fields by hand: the owner and an admin flag." },
  { id: "sqli", layer: "input", core: true, api: "GET /api/notes/search", hook: "We know who you are. Can we trust what you type?", scene: "We added a search box, and Alice may only search her own notes. She types a piece of SQL instead of a word." },
  { id: "ssrf", layer: "input", api: "POST /api/webhooks/validate", hook: "What if they type a web address?", scene: "Our app can notify another app at an address you give it. The attacker gives an internal address that only our server can reach." },
  { id: "errors", layer: "input", api: "GET /api/notes/{id}", hook: "Bad requests fail now. What do our errors say?", scene: "The attacker asks for a note that does not exist, just to read the error message." },
  { id: "flood", layer: "limits", api: "GET /api/notes", hook: "One normal request is fine. What about a huge one?", scene: "The attacker asks for 300,000 notes in one request, and can repeat it all day." },
  { id: "twice", layer: "limits", api: "POST /api/notes", hook: "What if the same request arrives twice?", scene: "The network is slow, so the phone sends the same request again. Imagine it was a payment." },
  { id: "refresh", layer: "proof", api: "POST /api/auth/refresh", hook: "What if someone copies the key that keeps you signed in?", scene: "A refresh token keeps Bob signed in for days, so he does not type his password every time. The attacker made a copy." },
  { id: "mfa", layer: "proof", api: "POST /api/notes/export", hook: "Is one stolen login enough to take everything?", scene: "The attacker is inside Bob's account and asks to export every secret at once." },
  { id: "backup", layer: "data", core: true, api: "The database itself", hook: "What if they skip the API and steal the database?", scene: "The API is strong now, so the attacker goes around it and steals a copy of the database. They can keep it for years and wait for a quantum computer." },
  { id: "tamper", layer: "data", core: true, api: "The database itself", hook: "What if they change the data instead?", scene: "This time the attacker can write to the database. They quietly change who a payment goes to." },
  { id: "logs", layer: "data", api: "Our log file", hook: "One place is left: our own logs.", scene: "The attacker signs in with a strange username. It hides a new line and a password, to plant a fake entry in our log." },
];
/* Each API can be tried from the opening screen. Requests are real and go to the secured API. */
const APIS = [
  { api: "POST /api/auth/token", use: "Sign in", risk: "Guess passwords all day", as: "none", body: { username: "alice", password: PASSWORDS.alice }, hint: "Alice gets a token. She sends it with every request after this." },
  { api: "GET /api/notes", use: "List my notes", risk: "Read everyone's notes, or ask for too many", hint: "Alice sees her own notes. Switch to Bob and send again." },
  { api: "GET /api/notes/{id}", path: "/api/notes/1", use: "Open one note", risk: "Change the number and open someone else's", hint: "The number in the address picks the note. Remember that number." },
  { api: "POST /api/notes", use: "Save a note", risk: "Save it as the admin, or save it twice", body: { title: "Wifi password", secretContent: "blue-river-42" }, hint: "Alice sends a title and a secret. The app adds the number and the owner." },
  { api: "GET /api/notes/search", path: "/api/notes/search?q=API", use: "Search my notes", risk: "Type SQL and get the whole table", hint: "The app looks for the word after q= in her note titles." },
  { api: "POST /api/notes/export", use: "Export everything", risk: "Take it all with one stolen login", as: "bob", code: true, hint: "Bob adds the code from his phone and gets all his notes at once." },
  { api: "POST /api/webhooks/validate", use: "Notify another app", risk: "Send our server to an internal address", body: { targetUrl: "https://hooks.example.com/new-note", eventType: "note.created" }, hint: "The app checks that the address is approved and really exists. This one is made up." },
];
/* Long tokens and signatures are shortened so the reply fits on screen */
const tidy = v => Array.isArray(v) ? v.map(tidy) : v && typeof v === "object"
  ? ("secretContent" in v ? { id: v.id, owner: v.owner, title: v.title, secretContent: v.secretContent } : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, typeof x === "string" && x.length > 80 ? short(x, 28) : tidy(x)]))) : v;
const saved = k => { try { return localStorage.getItem(k); } catch { return null; } };
const save = (k, v) => { try { localStorage.setItem(k, v); } catch { /* fine */ } };
let short_ = saved("story") === "short", steps = [], layers = [];
function choose() {
  steps = STORY.filter(s => s.core || !short_).map(s => ({ ...ATTACKS.find(a => a.id === s.id), ...s }));
  layers = LAYERS.filter(l => steps.some(s => s.layer === l.id));
}

/* ---------- drawing: the left side is missing one layer, the right side shows every layer added so far ---------- */
const VX = 556, Y = 118;
const walls = () => layers.filter(l => l.id !== "data");
const wallX = i => { const n = walls().length; return n === 1 ? 300 : 142 + i * (330 / (n - 1)); };
const layerIndex = a => layers.findIndex(l => l.id === a.layer);
const words = (t, x, cls, base) => { const w = t.split(" "); return w.map((s, k) => `<text class="${cls}" x="${x}" y="${base - (w.length - 1 - k) * 20}" text-anchor="middle">${s}</text>`).join(""); };
const VAULT = `<circle class="ln" cx="${VX + 52}" cy="${Y}" r="17"/><path class="ln" d="M${VX + 52} ${Y - 26}v52M${VX + 26} ${Y}h52"/>`;
function drawing(a, side) {
  const broken = side === "broken", now = layerIndex(a), data = a.layer === "data";
  const w = walls().map((l, i) => {
    if (broken ? i !== now : i > now) return "";
    return `<line class="wall ${broken ? "gone" : i === now ? "" : "old"}" x1="${wallX(i)}" x2="${wallX(i)}" y1="66" y2="170"/>` + words(l.name, wallX(i), i === now ? "" : "mut", 52);
  }).join("");
  const label = data ? (broken ? "Unprotected data" : "Safe data") : "Notes";
  return `<svg viewBox="0 0 680 196" role="img" aria-label="${broken ? `No ${layers[now].name} protection` : `Protection so far: ${layers.slice(0, now + 1).map(l => l.name).join(", ")}`}">
  <circle class="ln" cx="42" cy="98" r="12"/><path class="ln" d="M20 142c0-32 44-32 44 0"/><text x="42" y="172" text-anchor="middle">Attacker</text>
  ${w}<rect class="vault ${broken && data ? "open" : !broken && data ? "safe" : ""}" x="${VX}" y="66" width="104" height="104"/>${VAULT}${words(label, VX + 52, "", 52)}<g class="shot"></g></svg>`;
}
async function shoot(svg, a, got) {
  const g = $(".shot", svg), ns = "http://www.w3.org/2000/svg"; g.replaceChildren();
  const data = a.layer === "data", around = data && a.id !== "logs";
  const endX = got ? VX + 36 : data ? VX - 7 : wallX(layerIndex(a)) - 5;
  const p = document.createElementNS(ns, "path"); p.setAttribute("class", "ray");
  p.setAttribute("d", around ? `M88 ${Y}V186H${VX - 26}V${Y}H${endX}` : `M72 ${Y}H${endX}`); g.append(p);
  if (!still.matches) {
    const n = p.getTotalLength(); p.style.strokeDasharray = n;
    await p.animate([{ strokeDashoffset: n }, { strokeDashoffset: 0 }], { duration: 250 + n * 1.5, easing: "linear" }).finished; p.style.strokeDasharray = "";
  }
  const m = document.createElementNS(ns, "g");
  m.innerHTML = got ? `<path class="hit" d="M${endX - 4} ${Y - 14}l22 14l-22 14z"/>` : `<path class="ray" d="M${endX - 22} ${Y - 14}l18 28M${endX - 4} ${Y - 14}l-18 28"/>`;
  g.append(m);
}

/* ---------- page ---------- */
const results = {}; let current = 0, busy = false; // 0 is the opening, then the steps, then the ending
const last = () => steps.length + 1;
const DONE_ICON = '<svg class="done" viewBox="0 0 24 24" role="img" aria-label="Completed"><circle cx="12" cy="12" r="10"/><path d="m8 12.5 2.7 2.7L16 9.5"/></svg>';
const button = (text, cls, onclick) => el("button", { type: "button", className: "btn " + cls, textContent: text, onclick });

function buildList() {
  const list = $("#list"); list.replaceChildren(); let layer;
  const row = (i, num, text) => { const b = el("button", { type: "button", onclick: () => open(i) }, el("span", { className: "num", textContent: num }), el("span", { textContent: text }), el("span", { className: "tick" })); b.dataset.i = i; return b; };
  list.append(el("li", {}, row(0, "", "Meet the app")));
  steps.forEach((a, k) => {
    const li = el("li");
    if (a.layer !== layer) { layer = a.layer; const l = LAYERS.find(x => x.id === layer); li.append(el("h2", {}, el("b", { textContent: l.name }), " " + l.says)); }
    li.append(row(k + 1, k + 1, a.name)); list.append(li);
  });
  list.append(el("li", { className: "end" }, row(last(), "", "The finished app")));
  const swap = button(short_ ? `Show all ${STORY.length} steps` : `Short story, ${STORY.filter(s => s.core).length} steps`, "quiet", () => { if (busy) return; const id = steps[current - 1]?.id, end = current === last(); short_ = !short_; save("story", short_ ? "short" : "full"); choose(); buildList(); open(end ? last() : Math.max(0, steps.findIndex(s => s.id === id) + 1)); });
  list.append(el("li", { className: "swap" }, swap));
}
function mark() {
  document.querySelectorAll("#list button[data-i]").forEach(b => {
    if (+b.dataset.i === current) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
    const a = steps[b.dataset.i - 1], r = a && results[a.id]; $(".tick", b).innerHTML = r?.broken && r?.fixed ? DONE_ICON : "";
  });
}
function sideView(a, side) {
  const broken = side === "broken", s = el("section", { className: "side " + side });
  const btn = button("Attack", broken ? "attack" : "", () => attack(side)); btn.setAttribute("aria-label", broken ? "Attack without the protection" : "Attack with the protection");
  const v = el("div", { className: "verdict" }, el("p", { className: "idle", textContent: broken ? "Press Attack to send a real request." : "Then send the same attack here." })); v.setAttribute("aria-live", "polite");
  s.append(el("div", { className: "bar" }, el("h3", { textContent: broken ? "Before" : "After" }), btn), el("figure", { innerHTML: drawing(a, side) }), v, el("div", { className: "wire" }));
  s.append(el("details", { className: "code", open: saved("code") === "1", ontoggle: e => save("code", e.target.open ? "1" : "0") }, el("summary", { textContent: broken ? "The mistake" : "The fix in code" }), el("pre", { textContent: a[side].code })));
  return s;
}
function open(i, focus = true) {
  if (busy || i < 0 || i > last()) return; current = i;
  const main = $("#main"), box = el("div", { className: "in" }), a = steps[i - 1]; mark();
  history.replaceState(null, "", "#" + (a ? a.id : i ? "scorecard" : "app"));
  if (!i) opening(box); else if (!a) ending(box); else step(box, a);
  main.replaceChildren(box); if (focus) main.focus(); scrollTo(0, 0);
}
function step(box, a) {
  const next = steps[current], l = LAYERS.find(x => x.id === a.layer), first = steps[current - 2]?.layer !== a.layer;
  box.append(el("div", { className: "head" }, el("h2", { textContent: a.title }), el("p", { className: "story", textContent: a.scene }),
    el("div", { className: "steps" }, button("Back", "quiet", () => open(current - 1)), button("Next", "quiet", () => open(current + 1)))));
  box.append(el("p", { className: "target" }, "Under attack: ", el("code", { textContent: a.api })));
  if (a.input) { const f = el("input", { value: a.input.value, id: "payload", maxLength: 90, spellcheck: false, autocomplete: "off" }); box.append(el("div", { className: "payload" }, el("label", { textContent: a.input.label, htmlFor: "payload" }), f, button("Use the original", "quiet", () => { f.value = a.input.value; }))); }
  box.append(el("div", { className: "pair" }, sideView(a, "broken"), sideView(a, "fixed")));
  const fix = el("div", { className: "fix", hidden: true }, el("p", {}, el("b", { textContent: first ? `New layer, ${l.name}: ` : `${l.name} gets stronger: ` }), a.fix));
  fix.append(el("div", { className: "onward" }, el("p", { textContent: next ? next.hook : "Every layer is in place." }), button(next ? "Next attack" : "See the finished app", "", () => open(current + 1))));
  box.append(fix);
}
function tryIt(a) {
  const [method, address] = a.api.split(" "), field = (label, node) => el("label", { className: "field" }, label, node);
  const who = el("select", {}, ...[["alice", "Alice"], ["bob", "Bob"], ["none", "Nobody, no login"]].map(([value, textContent]) => el("option", { value, textContent }))); who.value = a.as || "alice";
  const path = el("input", { value: a.path || address, spellcheck: false, autocomplete: "off" });
  const body = a.body && el("textarea", { value: show(a.body), rows: 4, spellcheck: false });
  const code = a.code && el("input", { value: "", inputMode: "numeric", maxLength: 6, autocomplete: "off" });
  const newCode = async () => { code.value = (await http("GET", "/lab/support/phone")).data.code; };
  const res = el("pre", { className: "idle", textContent: "Press Send to see the reply." }), says = el("p", { className: "says" }); res.setAttribute("aria-live", "polite");
  const send = button("Send", "", async () => {
    let json; says.textContent = "";
    if (!path.value.startsWith("/api/")) { res.textContent = "The address has to start with /api/"; return; }
    try { json = body ? JSON.parse(body.value) : undefined; } catch { res.textContent = "The body is not valid JSON. Check the quotes and commas."; return; }
    send.disabled = true; res.className = "idle"; res.textContent = "Sending…";
    try {
      const token = who.value === "none" ? undefined : await tokenFor(who.value);
      const r = await http(method, path.value, { token, body: json, headers: code && code.value ? { "X-Step-Up-Code": code.value } : {} });
      res.className = ""; res.textContent = `HTTP ${r.status}\n\n${show(tidy(r.data))}`;
      says.textContent = r.ok ? a.hint : r.status === 429 ? "Too many wrong passwords, so this account is locked for a while. Restarting the app unlocks it." : a.api.includes("webhooks") ? a.hint : code && r.status === 403 ? "Each phone code works once. Wait up to 30 seconds, then get a new one." : "";
    } catch (e) { res.textContent = "The request could not run. " + e.message; }
    send.disabled = false;
  });
  const left = el("section", {}, el("h3", { textContent: "Request" }), field("Sent by", who), field(`${method} address`, path));
  if (body) left.append(field("Body", body));
  if (code) { newCode().catch(() => {}); left.append(field("Code from Bob's phone", code), button("Get a new code", "quiet", () => newCode().catch(() => {}))); }
  left.append(send);
  return [el("div", { className: "talk" }, left, el("section", {}, el("h3", { textContent: "Response" }), res)), says];
}
function apiTable() {
  const body = el("tbody");
  APIS.forEach(a => {
    const btn = el("button", { type: "button", className: "api" }, el("code", { textContent: a.api })); btn.setAttribute("aria-expanded", "false");
    const row = el("tr", {}, el("td", {}, btn), el("td", { textContent: a.use }), el("td", { textContent: a.risk })); body.append(row);
    btn.onclick = () => {
      const wasOpen = btn.getAttribute("aria-expanded") === "true";
      body.querySelectorAll(".live").forEach(n => n.remove()); body.querySelectorAll(".api").forEach(b => b.setAttribute("aria-expanded", "false"));
      if (wasOpen) return;
      btn.setAttribute("aria-expanded", "true"); row.after(el("tr", { className: "live" }, el("td", { colSpan: 3 }, ...tryIt(a))));
    };
  });
  return el("div", { className: "scroll" }, el("table", { className: "apis" }, el("thead", {}, el("tr", {}, ...["API", "What it is for", "How it can be attacked"].map(t => el("th", { textContent: t, scope: "col" })))), body));
}
function opening(box) {
  box.append(el("div", { className: "head" }, el("h2", { textContent: "This API works perfectly. That is the problem." }),
    el("p", { className: "story", textContent: "Vault is a small app for private notes: passwords, API keys, recovery codes. Alice and Bob use it, and an admin looks after it. We built it quickly, every feature works, and nothing is protected yet." }),
    el("div", { className: "steps" }, button("Start the story", "attack", () => open(1)))));
  box.append(el("p", { className: "target", textContent: "Click an API to try it. Change the request, press Send, and see the reply. These requests go to the finished, protected version." }), apiTable());
  box.append(el("div", { className: "fix" }, el("p", {}, el("b", { textContent: "The plan: " }), `we attack the app ${steps.length} times. After each attack we add the protection that stops it, until these ${layers.length} layers are in place: ${layers.map(l => l.name.toLowerCase()).join(", ")}.`)));
}
async function attack(side) {
  const a = steps[current - 1]; if (!a || busy) return; busy = true;
  const s = $(".side." + side), v = $(".verdict", s), w = $(".wire", s), all = document.querySelectorAll(".bar .btn"); all.forEach(b => { b.disabled = true; });
  v.className = "verdict"; v.replaceChildren(el("p", { className: "idle", textContent: "Sending the attack…" })); w.replaceChildren(); $(".shot", s).replaceChildren();
  try {
    const r = await a[side].run($("#payload")?.value); await shoot($("svg", s), a, r.got);
    v.classList.toggle("bad", r.got); v.replaceChildren(el("b", { textContent: r.say }), el("p", { textContent: r.why }));
    w.replaceChildren(el("h4", { textContent: a.id === "sqli" ? "What the database was asked" : a.api === "The database itself" ? "What the attacker took or changed" : "What the attacker sent" }), el("pre", { textContent: r.req }), el("h4", { textContent: a.id === "logs" ? "What the log shows" : a.id === "backup" ? "What the thief sees" : "What came back" }), el("pre", { textContent: r.res }));
    (results[a.id] ||= {})[side] = r; if (side === "fixed" && !r.got) $(".fix").hidden = false;
  } catch (e) { failed(v, e); }
  all.forEach(b => { b.disabled = false; }); busy = false; mark();
}
function failed(v, e) {
  const off = e instanceof TypeError && /fetch|network|load/i.test(e.message);
  v.replaceChildren(el("b", { textContent: "The attack could not run" }), el("p", { textContent: off ? "The app is not answering. Check that it is still running with the lab profile." : e.message }));
}
function ending(box) {
  const run = button("Attack everything again", "attack", () => all(run));
  box.append(el("div", { className: "head" }, el("h2", { textContent: "Same app, same attacks, new result" }), el("p", { className: "story", textContent: `The features did not change. We added ${layers.length} layers, one at a time. Now send all ${steps.length} attacks again.` }), el("div", { className: "steps" }, run)));
  const body = el("tbody"); box.append(el("div", { className: "scroll" }, el("table", {}, el("thead", {}, el("tr", {}, ...["Attack", "Layer that stops it", "Before", "After"].map(t => el("th", { textContent: t, scope: "col" })))), body)));
  steps.forEach(a => { const tr = el("tr", {}, el("td", { textContent: a.name }), el("td", { textContent: LAYERS.find(l => l.id === a.layer).name }), el("td"), el("td")); tr.dataset.id = a.id; body.append(tr); fill(tr, a); });
  box.append(el("div", { className: "fix" }, el("p", {}, el("b", { textContent: "Still to do before real users: " }), "keep the keys in a key vault, use a real database, send logs to one safe place, and move login tokens to post-quantum signatures.")));
}
function fill(tr, a) { ["broken", "fixed"].forEach((side, k) => { const r = results[a.id]?.[side], td = tr.children[k + 2]; td.textContent = r ? r.say : "Not run yet"; td.className = !r || r.failed ? "idle" : r.got ? "bad" : "good"; }); }
async function all(btn) {
  if (busy) return; busy = true; btn.disabled = true;
  for (const a of steps) { const tr = $(`tr[data-id=${a.id}]`); results[a.id] = {};
    for (const side of ["broken", "fixed"]) { try { results[a.id][side] = await a[side].run(a.input?.value); } catch (e) { results[a.id][side] = { say: "Could not run: " + e.message, failed: true }; } fill(tr, a); await wait(still.matches ? 0 : 120); } }
  busy = false; btn.disabled = false; mark();
}
function theme(dark) { document.documentElement.dataset.theme = dark ? "dark" : "light"; $("#theme").textContent = dark ? "Paper mode" : "Blueprint mode"; save("theme", dark ? "dark" : "light"); }
$("#theme").onclick = () => theme(document.documentElement.dataset.theme !== "dark");
addEventListener("keydown", e => {
  if (e.target.matches("input, textarea, select") || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === "ArrowRight") open(current + 1); else if (e.key === "ArrowLeft") open(current - 1);
  else if (e.key === "1") attack("broken"); else if (e.key === "2") attack("fixed");
});
theme(saved("theme") === "dark"); choose(); buildList();
open(location.hash === "#scorecard" ? last() : steps.findIndex(a => "#" + a.id === location.hash) + 1, false);
