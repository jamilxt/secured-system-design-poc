package com.example.vault.lab;

import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * DELIBERATELY VULNERABLE. Each method repeats one mistake that the secured API fixes.
 * Only reachable through the local Attack Lab (see {@link LabConfig}). Never copy this code.
 */
@RestController
@Profile("lab")
@RequestMapping("/lab/broken")
public class BrokenVaultController {

    private static final String COLUMNS =
            "id AS \"id\", owner AS \"owner\", title AS \"title\", secret_content AS \"secretContent\", admin_only AS \"adminOnly\"";
    private static final Map<String, String> PASSWORDS = Map.of("alice", "dragon", "bob", "football");

    private final LabDatabase db;
    private final Map<String, String> userByToken = new ConcurrentHashMap<>();
    private final Map<String, String> userByRefreshToken = new ConcurrentHashMap<>();

    BrokenVaultController(LabDatabase db) {
        this.db = db;
    }

    public record NewNote(String owner, String title, String secretContent, Boolean adminOnly) {}

    public record Login(String username, String password) {}

    public record Refresh(String refreshToken) {}

    // MISTAKE: no login check, so every note goes to anyone who asks
    @GetMapping("/notes")
    public List<Map<String, Object>> listAll() {
        return db.broken().queryForList("SELECT " + COLUMNS + " FROM lab_notes ORDER BY id");
    }

    // MISTAKES: never checks who owns the note, and sends internal errors to the caller
    @GetMapping("/notes/{id}")
    public ResponseEntity<Map<String, Object>> getById(@PathVariable long id) {
        try {
            return ResponseEntity.ok(db.broken().queryForMap(
                    "SELECT " + COLUMNS + " FROM lab_notes WHERE id = ?", id));
        } catch (RuntimeException ex) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("exception", ex.getClass().getName());
            body.put("message", "Note " + id + " not found in DB table lab_notes: " + ex.getMessage());
            body.put("trace", Arrays.stream(ex.getStackTrace()).limit(6).map(StackTraceElement::toString).toList());
            return ResponseEntity.internalServerError().body(body);
        }
    }

    // MISTAKE: the caller decides the owner and the admin flag. It also saves every retry again
    @PostMapping("/notes")
    @ResponseStatus(HttpStatus.CREATED)
    public Map<String, Object> create(@RequestBody NewNote note) {
        db.broken().update("INSERT INTO lab_notes (owner, title, secret_content, admin_only) VALUES (?, ?, ?, ?)",
                note.owner(), note.title(), note.secretContent(), Boolean.TRUE.equals(note.adminOnly()));
        return db.broken().queryForMap("SELECT " + COLUMNS + " FROM lab_notes ORDER BY id DESC LIMIT 1");
    }

    // MISTAKE: user input is glued into the SQL text
    @GetMapping("/notes/search")
    public List<Map<String, Object>> search(@RequestParam String q) {
        String sql = "SELECT " + COLUMNS + " FROM lab_notes WHERE owner = 'alice' AND title LIKE '%" + q + "%'";
        return db.broken().queryForList(sql);
    }

    // MISTAKE: unlimited password guesses
    @PostMapping("/login")
    public ResponseEntity<Map<String, String>> login(@RequestBody Login login) {
        String expected = PASSWORDS.get(login.username());
        if (expected == null || !expected.equals(login.password())) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("detail", "Wrong password"));
        }
        String refreshToken = "refresh-" + UUID.randomUUID();
        userByRefreshToken.put(refreshToken, login.username());
        return ResponseEntity.ok(Map.of("accessToken", newToken(login.username()), "refreshToken", refreshToken));
    }

    // MISTAKE: logout only tells the browser to forget the token. The server still accepts it
    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout() {
    }

    // MISTAKE: the same refresh token works forever, for everyone who holds a copy
    @PostMapping("/refresh")
    public ResponseEntity<Map<String, String>> refresh(@RequestBody Refresh request) {
        String user = userByRefreshToken.get(request.refreshToken());
        if (user == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        return ResponseEntity.ok(Map.of("accessToken", newToken(user)));
    }

    // MISTAKE: a stolen login is enough to export every secret. No second factor
    @PostMapping("/notes/export")
    public ResponseEntity<List<Map<String, Object>>> export(
            @RequestHeader(value = "Authorization", defaultValue = "") String authorization) {
        String user = userByToken.get(authorization.replace("Bearer ", ""));
        if (user == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        return ResponseEntity.ok(db.broken().queryForList(
                "SELECT " + COLUMNS + " FROM lab_notes WHERE owner = ? ORDER BY id", user));
    }

    // MISTAKE: the caller picks how much work the server does
    @GetMapping("/report")
    public Map<String, Object> report(@RequestParam int size) {
        int rows = Math.clamp(size, 1, 300_000); // capped so the lab cannot freeze your own computer
        long started = System.nanoTime();
        long bytes = 0;
        List<String> loaded = new ArrayList<>();
        for (int i = 0; i < rows; i++) {
            String row = "{\"id\":" + i + ",\"title\":\"Note " + i + "\",\"secretContent\":\"secret-" + i + "\"}";
            loaded.add(row);
            bytes += row.length();
        }
        return Map.of("rowsLoaded", loaded.size(), "bytesBuilt", bytes,
                "milliseconds", (System.nanoTime() - started) / 1_000_000);
    }

    // MISTAKE: the server opens any address the caller gives it, including internal ones.
    // The lab only lets it reach the fake credentials page below, so it cannot be used against anything real
    @GetMapping("/webhook")
    public ResponseEntity<String> webhook(@RequestParam String url) throws IOException, InterruptedException {
        URI target = URI.create(url);
        if (!"http".equals(target.getScheme()) || !"127.0.0.1".equals(target.getHost())
                || !"/lab/internal/cloud-credentials".equals(target.getPath())) {
            return ResponseEntity.badRequest().body("The lab only opens its own fake credentials page.");
        }
        try (HttpClient client = HttpClient.newHttpClient()) {
            HttpResponse<String> response = client.send(
                    HttpRequest.newBuilder(target).build(), HttpResponse.BodyHandlers.ofString());
            return ResponseEntity.ok(response.body());
        }
    }

    // MISTAKE: a changed row looks exactly like a good one, because nothing is signed
    @PostMapping("/notes/{id}/tamper")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void tamper(@PathVariable long id, @RequestParam String title) {
        db.broken().update("UPDATE lab_notes SET title = ? WHERE id = ?", title, id);
    }

    private String newToken(String user) {
        String token = "token-" + UUID.randomUUID();
        userByToken.put(token, user);
        return token;
    }
}
