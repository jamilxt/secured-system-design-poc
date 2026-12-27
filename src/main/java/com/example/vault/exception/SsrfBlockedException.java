package com.example.vault.exception;

/**
 * Thrown when an outbound URL fails SSRF validation (disallowed scheme, host, port, or resolved IP).
 * Mapped to HTTP 400 Bad Request with an RFC 9457 ProblemDetail.
 */
public class SsrfBlockedException extends RuntimeException {
    public SsrfBlockedException(String message) {
        super(message);
    }
}
