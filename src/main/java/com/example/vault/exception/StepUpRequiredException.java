package com.example.vault.exception;

/**
 * Thrown when a sensitive operation requires a fresh RFC 6238 TOTP step-up verification code
 * in the {@code X-Step-Up-Code} header and the code is missing, invalid, or already consumed.
 */
public class StepUpRequiredException extends RuntimeException {
    public StepUpRequiredException(String message) {
        super(message);
    }
}
