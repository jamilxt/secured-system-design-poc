package com.example.vault.exception;

/**
 * Thrown when a username exceeds the failed-login threshold and is temporarily locked.
 * Mapped to HTTP 429 Too Many Requests with a {@code Retry-After} header and a generic message
 * so attackers cannot confirm whether the target username exists.
 */
public class AccountLockedException extends RuntimeException {

    private final long retryAfterSeconds;

    public AccountLockedException(long retryAfterSeconds) {
        super("Too many failed login attempts");
        this.retryAfterSeconds = Math.max(1L, retryAfterSeconds);
    }

    public long getRetryAfterSeconds() {
        return retryAfterSeconds;
    }
}
