package com.example.vault.security;

import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Expiring JWT revocation blocklist keyed by the token's unique {@code jti} (JWT ID) claim.
 *
 * <p>Why this matters:
 * Stateless JWTs remain valid until their {@code exp} timestamp even after a user logs out or
 * a token is stolen. Pairing short-lived access tokens (15 min) with a {@code jti} revocation
 * list lets the API kill compromised sessions immediately while keeping memory bounded (entries
 * are purged shortly after their original expiration).
 *
 * <p>Production note:
 * In a multi-instance deployment behind a load balancer, back this service with Redis using
 * {@code SET jti:<id> 1 EX <remainingSeconds>} so every instance sees revocations immediately.
 */
@Service
public class TokenRevocationService {

    // The JWT decoder still accepts a token up to 60 seconds after its expiry (clock skew),
    // so a revoked one has to stay blocked for longer than that
    private static final Duration CLOCK_SKEW_MARGIN = Duration.ofMinutes(2);

    private final Map<String, Instant> revokedTokens = new ConcurrentHashMap<>();
    private final Clock clock;

    public TokenRevocationService() {
        this(Clock.systemUTC());
    }

    TokenRevocationService(Clock clock) {
        this.clock = clock;
    }

    /**
     * Marks a JWT ID ({@code jti}) as revoked until no decoder would accept it any more.
     */
    public void revoke(String jti, Instant expiresAt) {
        if (jti == null || jti.isBlank()) {
            return;
        }
        purgeExpired();
        Instant effectiveExpiry = (expiresAt != null) ? expiresAt : clock.instant().plusSeconds(900);
        revokedTokens.put(jti, effectiveExpiry.plus(CLOCK_SKEW_MARGIN));
    }

    /**
     * Returns {@code true} if the given {@code jti} has been revoked and could still be accepted.
     */
    public boolean isRevoked(String jti) {
        if (jti == null || jti.isBlank()) {
            return false;
        }
        Instant expiresAt = revokedTokens.get(jti);
        if (expiresAt == null) {
            return false;
        }
        if (clock.instant().isAfter(expiresAt)) {
            revokedTokens.remove(jti, expiresAt);
            return false;
        }
        return true;
    }

    /**
     * Removes expired entries so the in-memory blocklist never grows without bound.
     */
    public void purgeExpired() {
        Instant now = clock.instant();
        revokedTokens.entrySet().removeIf(entry -> now.isAfter(entry.getValue()));
    }
}
