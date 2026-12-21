package com.example.vault.exception;

/**
 * Thrown when a client reuses an {@code Idempotency-Key} with a different request payload.
 * Mapped to HTTP 409 Conflict per IETF Idempotency-Key Header draft & Stripe/banking API standards.
 */
public class IdempotencyConflictException extends RuntimeException {
    public IdempotencyConflictException(String message) {
        super(message);
    }
}
