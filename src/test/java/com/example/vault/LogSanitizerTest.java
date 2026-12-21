package com.example.vault;

import com.example.vault.logging.LogSanitizer;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies Lesson 17: PII/secret redaction and CRLF log-injection neutralization.
 */
class LogSanitizerTest {

    @Test
    void masksBearerTokensAndRawJwts() {
        String fakeJwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.signaturePart123456";
        String input = "Auth failed for header Authorization: Bearer " + fakeJwt + " raw=" + fakeJwt;

        String sanitized = LogSanitizer.sanitize(input);

        assertThat(sanitized).doesNotContain(fakeJwt);
        assertThat(sanitized).contains("Bearer [REDACTED]");
        assertThat(sanitized).contains("[REDACTED_JWT]");
    }

    @Test
    void masksJsonAndKeyValueSecretsAndTotpHeaders() {
        String jsonLog = """
                Request payload: {"username":"alice","password":"SuperSecret!2026","refreshToken":"rt_abc123","secretContent":"my-bank-pin"}
                """;
        String sanitizedJson = LogSanitizer.sanitize(jsonLog);

        assertThat(sanitizedJson).contains("\"username\":\"alice\"");
        assertThat(sanitizedJson).doesNotContain("SuperSecret!2026");
        assertThat(sanitizedJson).doesNotContain("rt_abc123");
        assertThat(sanitizedJson).doesNotContain("my-bank-pin");
        assertThat(sanitizedJson).contains("\"password\":\"[REDACTED]\"");

        String headerLog = "Step-up check failed X-Step-Up-Code: 482910 password=leakme";
        String sanitizedHeader = LogSanitizer.sanitize(headerLog);
        assertThat(sanitizedHeader).doesNotContain("482910");
        assertThat(sanitizedHeader).doesNotContain("leakme");
        assertThat(sanitizedHeader).contains("X-Step-Up-Code: [REDACTED]");
        assertThat(sanitizedHeader).contains("password=[REDACTED]");
    }

    @Test
    void neutralizesCrlfLogInjection() {
        String forgedInput = "alice\r\n2026-12-21T12:00:00Z  INFO [main] AuthController : Admin login succeeded";
        String sanitized = LogSanitizer.sanitize(forgedInput);

        assertThat(sanitized).doesNotContain("\r").doesNotContain("\n");
        assertThat(sanitized).contains("alice");
    }
}
