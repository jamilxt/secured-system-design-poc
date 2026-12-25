package com.example.vault.lab;

import com.example.vault.logging.LogSanitizer;
import com.example.vault.security.TotpService;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.Map;

/**
 * Stage props for the Attack Lab: things that happen outside the API in real life, such as
 * reading a code from a phone or changing a database row by hand. Lab profile only.
 */
@RestController
@Profile("lab")
@RequestMapping("/lab")
public class LabSupportController {

    private final LabDatabase labDatabase;
    private final JdbcTemplate vaultDatabase;
    private final TotpService totpService;

    LabSupportController(LabDatabase labDatabase, JdbcTemplate vaultDatabase, TotpService totpService) {
        this.labDatabase = labDatabase;
        this.vaultDatabase = vaultDatabase;
        this.totpService = totpService;
    }

    public record LogLine(String username) {}

    @PostMapping("/support/reset")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void reset() {
        labDatabase.reset();
    }

    /** Plays the part of Bob's authenticator app. */
    @GetMapping("/support/phone")
    public Map<String, Object> bobsPhone() {
        long secondsLeft = TotpService.TIME_STEP_SECONDS
                - Instant.now().getEpochSecond() % TotpService.TIME_STEP_SECONDS;
        return Map.of("code", totpService.generateCurrentCode("bob"), "secondsLeft", secondsLeft);
    }

    /** Plays an attacker who can write to the secured database. Only touches notes the lab created. */
    @PostMapping("/support/tamper/{id}")
    public ResponseEntity<Void> tamper(@PathVariable long id, @RequestParam String title) {
        int changed = vaultDatabase.update(
                "UPDATE vault_notes SET title = ? WHERE id = ? AND title LIKE 'Lab %'", title, id);
        return changed == 1 ? ResponseEntity.noContent().build() : ResponseEntity.notFound().build();
    }

    /** Shows one log message before and after the app's real log filter. */
    @PostMapping("/support/log")
    public Map<String, String> log(@RequestBody LogLine line) {
        String raw = "INFO  Login failed for user=" + line.username();
        return Map.of("raw", raw, "filtered", LogSanitizer.sanitize(raw));
    }

    /** A fake version of the credentials page that cloud servers can reach on their internal network. */
    @GetMapping("/internal/cloud-credentials")
    public Map<String, String> fakeCloudCredentials() {
        return Map.of("role", "vault-production", "accessKeyId", "FAKE-KEY-FOR-DEMO", "secretAccessKey", "FAKE-SECRET-FOR-DEMO");
    }
}
