package com.example.vault.logging;

import java.util.regex.Pattern;

/**
 * Scrubs sensitive credentials/PII and neutralizes CRLF log-injection characters from log messages.
 *
 * <p>Why this matters:
 * <ul>
 *   <li><b>Secret leakage:</b> Exception messages, HTTP client debug logs, or request dumps often
 *       accidentally capture {@code Authorization: Bearer <jwt>}, passwords, refresh tokens, or
 *       decrypted secrets—exposing them in CloudWatch/ELK/Datadog to anyone with log access.</li>
 *   <li><b>CRLF log injection (CWE-117):</b> Unsanitized user input containing {@code \r\n} lets an
 *       attacker forge fake log entries (e.g., fake "ADMIN LOGIN SUCCEEDED" lines) to hide tracks
 *       or poison SIEM alerts.</li>
 * </ul>
 */
public final class LogSanitizer {

    // Matches "Bearer <token>" (case-insensitive)
    private static final Pattern BEARER_PATTERN = Pattern.compile(
            "(?i)(Bearer\\s+)[A-Za-z0-9._~+/=-]+"
    );

    // Matches raw 3-segment JWTs (header.payload.signature starting with base64url '{"' -> eyJ)
    private static final Pattern RAW_JWT_PATTERN = Pattern.compile(
            "eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}"
    );

    // Matches JSON string secrets: "password":"...", "refreshToken":"...", "secretContent":"...", etc.
    private static final Pattern JSON_SECRET_PATTERN = Pattern.compile(
            "(?i)(\"(?:password|refreshToken|accessToken|secretContent|apiKey|api_key|token|totpSecret)\"\\s*:\\s*\")([^\"\\\\]*+(?:\\\\.[^\"\\\\]*+)*+)(\")"
    );

    // Matches "Authorization: Basic xyz": the scheme stays, everything after it goes
    private static final Pattern AUTHORIZATION_PATTERN = Pattern.compile(
            "(?i)(Authorization\\s*[:=]\\s*(?:Basic|Digest|Negotiate|Token|ApiKey)\\s+)[^\\s,;]+"
    );

    // Matches header or key=value secrets: X-Step-Up-Code: 123456, password=abc, password="two words", "password": 1234
    private static final Pattern KV_SECRET_PATTERN = Pattern.compile(
            "(?i)((?:password|refreshToken|accessToken|secretContent|api_key|apiKey|X-Step-Up-Code|Authorization)\"?\\s*[:=]\\s*)(?!(?:Bearer|Basic|Digest|Negotiate|Token|ApiKey)\\s|\"?\\[REDACTED)(\"[^\"]*\"|[^\\s,;\\]}\"]+)"
    );

    private LogSanitizer() {}

    /**
     * Redacts secrets/tokens and neutralizes CRLF control characters in a single pass.
     */
    public static String sanitize(String raw) {
        if (raw == null || raw.isEmpty()) {
            return raw;
        }
        String result = raw;
        // 1. Neutralize CRLF / control-character log injection first
        result = result
                .replace("\r\n", " \\n ")
                .replace("\r", " \\r ")
                .replace("\n", " \\n ")
                .replaceAll("[\\p{Cntrl}\\u0085\\u2028\\u2029]", " "); // tabs, terminal colour codes, Unicode line breaks

        // 2. Redact Bearer tokens, raw JWTs, JSON secrets, and key=value / header secrets
        result = BEARER_PATTERN.matcher(result).replaceAll("$1[REDACTED]");
        result = RAW_JWT_PATTERN.matcher(result).replaceAll("[REDACTED_JWT]");
        result = JSON_SECRET_PATTERN.matcher(result).replaceAll("$1[REDACTED]$3");
        result = AUTHORIZATION_PATTERN.matcher(result).replaceAll("$1[REDACTED]");
        result = KV_SECRET_PATTERN.matcher(result).replaceAll("$1[REDACTED]");
        return result;
    }
}
