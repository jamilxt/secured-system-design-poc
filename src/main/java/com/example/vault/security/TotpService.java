package com.example.vault.security;

import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Pure-Java RFC 6238 TOTP (Time-based One-Time Password) service for step-up MFA.
 *
 * <p>Implements standard 6-digit HMAC-SHA1 codes with a 30-second time step and ±1 step
 * clock-skew tolerance—compatible with Google Authenticator, 1Password, and Authy.
 *
 * <p>Includes <b>replay protection</b>: each user's last accepted time step is tracked so a
 * captured 6-digit code cannot be replayed a second time within its 30-second validity window.
 */
@Service
public class TotpService {

    public static final int DIGITS = 6;
    public static final long TIME_STEP_SECONDS = 30L;
    private static final int ALLOWED_SKEW_STEPS = 1;
    private static final int MODULO = 1_000_000; // 10^6

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Map<String, byte[]> userSecrets = new ConcurrentHashMap<>();
    private final Map<String, Long> lastUsedStepByUser = new ConcurrentHashMap<>();
    private final Map<String, Object> userLocks = new ConcurrentHashMap<>();
    private final LoginAttemptService wrongCodes;
    private final Clock clock;

    public TotpService() {
        this(Clock.systemUTC());
    }

    public TotpService(Clock clock) {
        this.clock = clock;
        this.wrongCodes = new LoginAttemptService(clock, LoginAttemptService.DEFAULT_MAX_ATTEMPTS,
                LoginAttemptService.DEFAULT_WINDOW, LoginAttemptService.DEFAULT_BASE_LOCKOUT);
        // Pre-provision 160-bit TOTP secrets for the demo accounts (in production, store encrypted in KMS/DB)
        provisionSecret("alice");
        provisionSecret("bob");
        provisionSecret("admin");
    }

    /**
     * Generates and stores a cryptographically random 160-bit TOTP secret for a user.
     */
    public byte[] provisionSecret(String username) {
        byte[] secret = new byte[20];
        SECURE_RANDOM.nextBytes(secret);
        userSecrets.put(username, secret);
        return secret.clone();
    }

    /**
     * Returns the current valid 6-digit TOTP code for a user (useful for tests & enrollment demos).
     */
    public String generateCurrentCode(String username) {
        byte[] secret = userSecrets.get(username);
        if (secret == null) {
            throw new IllegalArgumentException("No TOTP secret enrolled for user");
        }
        long step = clock.instant().getEpochSecond() / TIME_STEP_SECONDS;
        return generateCodeForStep(secret, step);
    }

    /**
     * Verifies a 6-digit TOTP code with ±1 time-step skew tolerance and constant-time comparison.
     * Prevents replay by ensuring a time step can only be consumed once per user. Five wrong codes lock
     * the check for a while, because a robot can try all one million codes (RFC 4226, section 7.3).
     */
    public boolean verifyCode(String username, String providedCode) {
        if (username == null || providedCode == null || !providedCode.matches("^\\d{6}$")) {
            return false;
        }
        byte[] secret = userSecrets.get(username);
        if (secret == null) {
            return false;
        }

        wrongCodes.checkAllowed(username);
        long currentStep = clock.instant().getEpochSecond() / TIME_STEP_SECONDS;
        byte[] providedBytes = providedCode.getBytes();

        for (long offset = -ALLOWED_SKEW_STEPS; offset <= ALLOWED_SKEW_STEPS; offset++) {
            long candidateStep = currentStep + offset;
            if (candidateStep < 0) {
                continue;
            }
            String expected = generateCodeForStep(secret, candidateStep);
            if (MessageDigest.isEqual(providedBytes, expected.getBytes())) {
                wrongCodes.recordSuccess(username);
                return consumeStep(username, candidateStep);
            }
        }
        wrongCodes.recordFailure(username);
        return false;
    }

    private boolean consumeStep(String username, long matchedStep) {
        Object lock = userLocks.computeIfAbsent(username, k -> new Object());
        synchronized (lock) {
            Long last = lastUsedStepByUser.get(username);
            if (last != null && matchedStep <= last) {
                return false; // Replay detected within same or older time step
            }
            lastUsedStepByUser.put(username, matchedStep);
            return true;
        }
    }

    /**
     * Computes RFC 4226 / RFC 6238 dynamic truncation over HMAC-SHA1(secret, bigEndian(step)).
     */
    public static String generateCodeForStep(byte[] secret, long timeStep) {
        try {
            byte[] counter = ByteBuffer.allocate(8).putLong(timeStep).array();
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(secret, "HmacSHA1"));
            byte[] hmac = mac.doFinal(counter);

            int offset = hmac[hmac.length - 1] & 0x0F;
            int binary = ((hmac[offset] & 0x7F) << 24)
                    | ((hmac[offset + 1] & 0xFF) << 16)
                    | ((hmac[offset + 2] & 0xFF) << 8)
                    | (hmac[offset + 3] & 0xFF);

            int otp = binary % MODULO;
            return String.format("%06d", otp);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA1 unavailable", e);
        }
    }
}
