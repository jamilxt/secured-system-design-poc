package com.example.vault.security;

import com.example.vault.exception.InvalidRefreshTokenException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages opaque refresh tokens with strict rotation and token-family reuse detection.
 *
 * <p>Security properties implemented here (RFC 9700 / OAuth 2.0 Security Best Current Practice):
 * <ol>
 *   <li><b>Hashed at rest:</b> Only the SHA-256 digest of each refresh token is stored—never the
 *       raw token value. A database dump cannot be used to mint new sessions.</li>
 *   <li><b>One-time rotation:</b> Every call to {@link #rotate(String)} invalidates the presented
 *       refresh token and issues a brand-new token inside the same {@code familyId}.</li>
 *   <li><b>Reuse detection:</b> If an already-used refresh token is presented again, someone
 *       (either the attacker or the victim) has a stolen copy. The service immediately revokes the
 *       <em>entire token family</em>, forcing re-authentication.</li>
 * </ol>
 */
@Service
public class RefreshTokenService {

    public static final long REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 3600L; // 7 days

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenService.class);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Map<String, StoredRefreshToken> tokensByHash = new ConcurrentHashMap<>();
    private final Map<String, Instant> revokedFamilies = new ConcurrentHashMap<>();
    private final Clock clock;

    public RefreshTokenService() {
        this(Clock.systemUTC());
    }

    RefreshTokenService(Clock clock) {
        this.clock = clock;
    }

    public record IssuedRefreshToken(String rawToken, String familyId, long expiresInSeconds) {}

    public record RotationResult(String username, List<String> roles, IssuedRefreshToken refreshToken) {}

    private static final class StoredRefreshToken {
        final String familyId;
        final String username;
        final List<String> roles;
        final Instant expiresAt;
        boolean used;

        StoredRefreshToken(String familyId, String username, List<String> roles, Instant expiresAt) {
            this.familyId = familyId;
            this.username = username;
            this.roles = List.copyOf(roles);
            this.expiresAt = expiresAt;
            this.used = false;
        }
    }

    /**
     * Starts a new refresh-token family on initial password login.
     */
    public IssuedRefreshToken issueFamily(String username, List<String> roles) {
        String familyId = UUID.randomUUID().toString();
        return createTokenInFamily(familyId, username, roles);
    }

    /**
     * Validates, consumes, and rotates a refresh token.
     * If a previously rotated token is replayed, the entire token family is immediately revoked.
     */
    public RotationResult rotate(String rawRefreshToken) {
        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            throw new InvalidRefreshTokenException("Invalid refresh token");
        }

        String hash = sha256Hex(rawRefreshToken);
        StoredRefreshToken stored = tokensByHash.get(hash);
        if (stored == null) {
            throw new InvalidRefreshTokenException("Invalid refresh token");
        }

        // Synchronize on the stored record to make one-time rotation atomic under concurrent requests
        synchronized (stored) {
            if (isFamilyRevoked(stored.familyId)) {
                throw new InvalidRefreshTokenException("Refresh token family has been revoked");
            }

            if (clock.instant().isAfter(stored.expiresAt)) {
                tokensByHash.remove(hash);
                throw new InvalidRefreshTokenException("Refresh token expired");
            }

            if (stored.used) {
                // REUSE DETECTED: a rotated token was replayed! Revoke the entire family.
                revokeFamily(stored.familyId);
                log.warn("Refresh token reuse detected for user='{}' family='{}'; revoked entire family",
                        stored.username, stored.familyId);
                throw new InvalidRefreshTokenException("Refresh token reuse detected");
            }

            stored.used = true;
        }

        IssuedRefreshToken next = createTokenInFamily(stored.familyId, stored.username, stored.roles);
        return new RotationResult(stored.username, stored.roles, next);
    }

    /**
     * Revokes a whole login session: its refresh tokens, and through {@link RevokedJwtValidator}
     * every access token that was issued in it.
     */
    public void revokeFamily(String familyId) {
        if (familyId == null || familyId.isBlank()) {
            return;
        }
        // Remember it until the newest token this family could hold has expired
        revokedFamilies.put(familyId, clock.instant().plusSeconds(REFRESH_TOKEN_TTL_SECONDS + 3600));
    }

    /**
     * Returns {@code true} if this login session was logged out or cancelled after a token was reused.
     */
    public boolean isFamilyRevoked(String familyId) {
        return familyId != null && revokedFamilies.containsKey(familyId);
    }

    /** Removes expired entries so logging in all day never fills the memory. */
    private void purgeExpired() {
        Instant now = clock.instant();
        tokensByHash.values().removeIf(token -> now.isAfter(token.expiresAt));
        revokedFamilies.values().removeIf(now::isAfter);
    }

    /**
     * Revokes every active refresh token family for a given user (e.g., password reset / global logout).
     */
    public void revokeAllForUser(String username) {
        if (username == null || username.isBlank()) {
            return;
        }
        tokensByHash.values().stream()
                .filter(t -> username.equals(t.username))
                .map(t -> t.familyId)
                .distinct()
                .forEach(this::revokeFamily);
    }

    private IssuedRefreshToken createTokenInFamily(String familyId, String username, List<String> roles) {
        purgeExpired();
        byte[] bytes = new byte[32]; // 256 bits of CSPRNG entropy
        SECURE_RANDOM.nextBytes(bytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);

        Instant expiresAt = clock.instant().plus(REFRESH_TOKEN_TTL_SECONDS, ChronoUnit.SECONDS);
        tokensByHash.put(sha256Hex(rawToken), new StoredRefreshToken(familyId, username, roles, expiresAt));
        return new IssuedRefreshToken(rawToken, familyId, REFRESH_TOKEN_TTL_SECONDS);
    }

    static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
