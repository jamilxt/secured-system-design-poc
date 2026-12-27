package com.example.vault.security;

import com.example.vault.exception.IdempotencyConflictException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.IntStream;

/**
 * Owner-scoped {@code Idempotency-Key} store preventing duplicate side effects from network retries
 * or replayed write requests.
 *
 * <p>Key security properties:
 * <ol>
 *   <li><b>Owner scoping:</b> Keys are partitioned by {@code owner + ":" + key}, so Alice cannot
 *       probe or collide with Bob's idempotency keys (preventing cross-tenant oracle attacks).</li>
 *   <li><b>Payload fingerprinting:</b> A SHA-256 hash of the canonical request payload is stored
 *       alongside the cached response. Replaying the same key with a <em>different</em> payload
 *       fails fast with {@code 409 Conflict}.</li>
 *   <li><b>Per-key atomicity &amp; TTL:</b> Concurrent retries on the same key synchronize on the
 *       same lock so the write executes at most once, and expired entries are automatically pruned.</li>
 * </ol>
 *
 * <p>Production note: In multi-instance deployments, persist idempotency records in PostgreSQL
 * (with a unique constraint on {@code (owner, idempotency_key)}) or Redis with TTL. The stored
 * response contains the decrypted secret, here only in memory; anything persisted must be encrypted.
 */
@Service
public class IdempotencyService {

    public static final Duration DEFAULT_TTL = Duration.ofHours(24);
    private static final Pattern VALID_KEY_PATTERN = Pattern.compile("^[A-Za-z0-9._:-]{1,128}$");

    private final Map<String, StoredRecord<?>> records = new ConcurrentHashMap<>();
    // A fixed set of locks: one per key would never be cleaned up
    private final Object[] locks = IntStream.range(0, 256).mapToObj(i -> new Object()).toArray();
    private final Clock clock;
    private final Duration ttl;

    public IdempotencyService() {
        this(Clock.systemUTC(), DEFAULT_TTL);
    }

    IdempotencyService(Clock clock, Duration ttl) {
        this.clock = clock;
        this.ttl = ttl;
    }

    public record ExecutionResult<T>(T body, boolean replayed) {}

    private record StoredRecord<T>(String payloadHash, T response, Instant expiresAt) {}

    /**
     * Executes {@code action} at most once per {@code (owner, idempotencyKey)} within the TTL window.
     */
    @SuppressWarnings("unchecked")
    public <T> ExecutionResult<T> execute(
            String owner,
            String idempotencyKey,
            String canonicalPayload,
            Supplier<T> action
    ) {
        if (idempotencyKey == null || !VALID_KEY_PATTERN.matcher(idempotencyKey).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Idempotency-Key must be 1-128 characters matching [A-Za-z0-9._:-]"
            );
        }

        String scopedKey = owner + ":" + idempotencyKey;
        String payloadHash = sha256Hex(canonicalPayload);
        Object lock = locks[Math.floorMod(scopedKey.hashCode(), locks.length)];

        synchronized (lock) {
            purgeExpired();
            StoredRecord<?> existing = records.get(scopedKey);
            if (existing != null && clock.instant().isBefore(existing.expiresAt())) {
                if (!MessageDigest.isEqual(
                        existing.payloadHash().getBytes(StandardCharsets.UTF_8),
                        payloadHash.getBytes(StandardCharsets.UTF_8)
                )) {
                    throw new IdempotencyConflictException(
                            "Idempotency-Key was already used with a different request payload"
                    );
                }
                return new ExecutionResult<>((T) existing.response(), true);
            }

            T created = action.get();
            records.put(scopedKey, new StoredRecord<>(payloadHash, created, clock.instant().plus(ttl)));
            return new ExecutionResult<>(created, false);
        }
    }

    private void purgeExpired() {
        Instant now = clock.instant();
        records.entrySet().removeIf(entry -> !now.isBefore(entry.getValue().expiresAt()));
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
