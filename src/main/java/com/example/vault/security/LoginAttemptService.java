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
 *
 * <p>Known trade-off: anyone who knows a username can lock it on purpose with five wrong passwords.
 * Real systems soften this with a CAPTCHA, a trusted-device check or passkeys.
 */
@Service
public class LoginAttemptService {

    public static final int DEFAULT_MAX_ATTEMPTS = 5;
    public static final Duration DEFAULT_WINDOW = Duration.ofMinutes(5);
    public static final Duration DEFAULT_BASE_LOCKOUT = Duration.ofMinutes(15);
    public static final Duration MAX_LOCKOUT = Duration.ofHours(2);

    private static final Duration FORGET_AFTER = Duration.ofHours(24);
    private static final Duration CLEANUP_INTERVAL = Duration.ofMinutes(1);

    private static final Logger log = LoggerFactory.getLogger(LoginAttemptService.class);

    private final Map<String, AttemptState> attempts = new ConcurrentHashMap<>();
    private final Clock clock;
    private final int maxAttempts;
    private final Duration window;
    private final Duration baseLockout;
    private volatile Instant nextCleanup = Instant.MIN;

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
        Instant lastSeen;
        int lockoutLevel;
        int inProgress; // guesses whose password is being checked right now
    }

    /**
     * Checks whether a login attempt for {@code username} is allowed, and reserves a place for it.
     * Attempts still in progress count too, otherwise a robot could send hundreds of guesses at the
     * same moment and have them all checked before the first failure is recorded.
     *
     * <p>Every allowed attempt must end with {@link #recordFailure}, {@link #recordSuccess} or {@link #release}.
     *
     * @throws AccountLockedException with the {@code Retry-After} seconds if the attempt is refused
     */
    public void checkAllowed(String username) {
        attempts.compute(normalize(username), (key, existing) -> {
            AttemptState state = existing != null ? existing : new AttemptState();
            Instant now = clock.instant();
            if (state.lockedUntil != null) {
                if (now.isBefore(state.lockedUntil)) {
                    throw new AccountLockedException(Duration.between(now, state.lockedUntil).toSeconds());
                }
                state.lockedUntil = null; // the lockout is over; lockoutLevel stays, so the next one is longer
            }
            forgetOldFailures(state, now);
            if (state.recentFailures.size() + state.inProgress >= maxAttempts) {
                throw new AccountLockedException(1);
            }
            state.inProgress++;
            state.lastSeen = now;
            return state;
        });
    }

    /**
     * Records a failed login attempt and engages progressive lockout once the threshold is reached.
     */
    public void recordFailure(String username) {
        forgetIdleUsernames();
        attempts.compute(normalize(username), (key, existing) -> {
            AttemptState state = existing != null ? existing : new AttemptState();
            Instant now = clock.instant();
            state.inProgress = Math.max(0, state.inProgress - 1);
            state.lastSeen = now;
            forgetOldFailures(state, now);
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
            return state;
        });
    }

    /**
     * Resets failure counters after a successful authentication.
     */
    public void recordSuccess(String username) {
        attempts.computeIfPresent(normalize(username), (key, state) -> {
            if (state.inProgress <= 1) {
                return null;
            }
            AttemptState fresh = new AttemptState();
            fresh.inProgress = state.inProgress - 1;
            fresh.lastSeen = clock.instant();
            return fresh;
        });
    }

    /**
     * Gives back the reserved place when the attempt ended without a verdict on the password.
     */
    public void release(String username) {
        attempts.computeIfPresent(normalize(username), (key, state) -> {
            state.inProgress = Math.max(0, state.inProgress - 1);
            return state;
        });
    }

    private void forgetOldFailures(AttemptState state, Instant now) {
        Instant cutoff = now.minus(window);
        while (!state.recentFailures.isEmpty() && state.recentFailures.peekFirst().isBefore(cutoff)) {
            state.recentFailures.pollFirst();
        }
    }

    /** Usernames are attacker-controlled, so names nobody has tried for a day must not fill the memory. */
    private void forgetIdleUsernames() {
        Instant now = clock.instant();
        if (now.isBefore(nextCleanup)) {
            return;
        }
        nextCleanup = now.plus(CLEANUP_INTERVAL);
        Instant cutoff = now.minus(FORGET_AFTER);
        for (String key : attempts.keySet()) {
            attempts.computeIfPresent(key, (k, state) -> state.lastSeen.isBefore(cutoff) ? null : state);
        }
    }

    private static String normalize(String username) {
        return username == null ? "" : username.trim().toLowerCase(Locale.ROOT);
    }
}
