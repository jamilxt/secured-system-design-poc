package com.example.vault.exception;

/**
 * Thrown when a refresh token is missing, malformed, expired, revoked, or replayed.
 * Always mapped to a generic 401 Unauthorized response so callers cannot distinguish
 * between expired, unknown, and revoked tokens.
 */
public class InvalidRefreshTokenException extends RuntimeException {
    public InvalidRefreshTokenException(String message) {
        super(message);
    }
}
