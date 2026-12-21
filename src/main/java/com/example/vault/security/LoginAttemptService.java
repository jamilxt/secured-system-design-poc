package com.example.vault.security;

import com.example.vault.exception.AccountLockedException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Application-level per-username rate limiting and progressive account lockout.
 *
 * <p>Why Nginx IP rate limiting alone is not enough:
 * Distributed botnets and AI-driven credential stuffing tools rotate across thousands of IPs,
 * staying below per-IP limits while hammering a single victim's username. Enforcing a sliding
 * failure window + progressive lockout per normalized username stops distributed brute-force
 * attacks at the application layer.
 *
 * <p>Note on username enumeration:
 * Lockouts are tracked for <em>any</em> attempted username (whether it exists or not) and return
 * the same generic 429 response, preventing attackers from probing valid usernames.
 */
@Service
public class LoginAttemptService {

    public static final int DEFAULT_MAX_ATTEMPTS = 5;
    public static final Duration DEFAULT_WINDOW = Duration.ofMinutes(5);
    public static final Duration DEFAULT_BASE_LOCKOUT = Duration.ofMinutes(15);
    public static final Duration MAX_LOCKOUT = Duration.ofHours(2);

    private static final Logger log = LoggerFactory.getLogger(LoginAttemptService.class);

    private final Map<String, AttemptState> attempts = new ConcurrentHashMap<>();
    private final Clock clock;
    private final int maxAttempts;
    private final Duration window;
    private final Duration baseLockout;

    public LoginAttemptService() {
        this(Clock.systemUTC(), DEFAULT_MAX_ATTEMPTS, DEFAULT_WINDOW, DEFAULT_BASE_LOCKOUT);
    }

    public LoginAttemptService(Clock clock, int maxAttempts, Duration window, Duration baseLockout) {
        this.clock = clock;
        this.maxAttempts = maxAttempts;
        this.window = window;
        this.baseLockout = baseLockout;
    }

    private static final class AttemptState {
        final Deque<Instant> recentFailures = new ArrayDeque<>();
        Instant lockedUntil;
        int lockoutLevel;
    }

    /**
     * Checks whether login attempts for {@code username} are currently allowed.
     * Throws {@link AccountLockedException} with exact {@code Retry-After} seconds if locked.
     */
    public void checkAllowed(String username) {
        String key = normalize(username);
        AttemptState state = attempts.get(key);
        if (state == null) {
            return;
        }
        synchronized (state) {
            Instant now = clock.instant();
            if (state.lockedUntil != null && now.isBefore(state.lockedUntil)) {
                long remaining = Math.max(1L, Duration.between(now, state.lockedUntil).toSeconds());
                throw new AccountLockedException(remaining);
            }
            if (state.lockedUntil != null && !now.isBefore(state.lockedUntil)) {
                // Lockout window has elapsed; clear lock but keep lockoutLevel for progressive backoff
                state.lockedUntil = null;
                state.recentFailures.clear();
            }
        }
    }

    /**
     * Records a failed login attempt and engages progressive lockout once the threshold is reached.
     */
    public void recordFailure(String username) {
        String key = normalize(username);
        AttemptState state = attempts.computeIfAbsent(key, k -> new AttemptState());
        synchronized (state) {
            Instant now = clock.instant();
            Instant cutoff = now.minus(window);
            while (!state.recentFailures.isEmpty() && state.recentFailures.peekFirst().isBefore(cutoff)) {
                state.recentFailures.pollFirst();
            }
            state.recentFailures.addLast(now);

            if (state.recentFailures.size() >= maxAttempts) {
                state.lockoutLevel = Math.min(state.lockoutLevel + 1, 4);
                long multiplier = 1L << (state.lockoutLevel - 1); // 1x, 2x, 4x, 8x
                Duration lockDuration = baseLockout.multipliedBy(multiplier);
                if (lockDuration.compareTo(MAX_LOCKOUT) > 0) {
                    lockDuration = MAX_LOCKOUT;
                }
                state.lockedUntil = now.plus(lockDuration);
                state.recentFailures.clear();
                log.warn("Account temporarily locked due to repeated failed logins (level={}, duration={}s)",
                        state.lockoutLevel, lockDuration.toSeconds());
            }
        }
    }

    /**
     * Resets failure counters after a successful authentication.
     */
    public void recordSuccess(String username) {
        attempts.remove(normalize(username));
    }

    private static String normalize(String username) {
        return username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
    }
}
