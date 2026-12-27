package com.example.vault.controller;

import com.example.vault.security.SsrfSafeUrlValidator;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Demonstrates SSRF-hardened outbound webhook validation (CWE-918, OWASP Top 10:2025 A01).
 * Any webhook target URL must pass {@link SsrfSafeUrlValidator} before it is accepted or invoked.
 */
@RestController
@RequestMapping("/api/webhooks")
public class WebhookController {

    private final SsrfSafeUrlValidator urlValidator;

    public WebhookController(SsrfSafeUrlValidator urlValidator) {
        this.urlValidator = urlValidator;
    }

    public record WebhookValidationRequest(
            @NotBlank(message = "targetUrl is required")
            String targetUrl,

            @NotBlank(message = "eventType is required")
            @Pattern(regexp = "^[a-z]+\\.[a-z_]+$", message = "eventType must match format like 'note.created'")
            String eventType
    ) {}

    public record WebhookValidationResponse(
            String normalizedUrl,
            String host,
            List<String> resolvedAddresses,
            String eventType,
            boolean redirectsDisabled
    ) {}

    @PostMapping("/validate")
    public WebhookValidationResponse validateWebhook(@Valid @RequestBody WebhookValidationRequest request) {
        SsrfSafeUrlValidator.ValidatedTarget target = urlValidator.validate(request.targetUrl());
        return new WebhookValidationResponse(
                target.uri().toString(),
                target.host(),
                target.resolvedAddresses(),
                request.eventType(),
                true
        );
    }
}
