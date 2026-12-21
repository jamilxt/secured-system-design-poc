package com.example.vault.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Dedicated input DTO preventing Mass Assignment.
 * Notice 'id', 'owner', 'adminOnly', and 'createdAt' are intentionally absent:
 * clients cannot tamper with privileged entity fields.
 */
public record CreateNoteRequest(
        @NotBlank(message = "Title is required")
        @Size(min = 3, max = 120, message = "Title must be between 3 and 120 characters")
        @Pattern(regexp = "^[\\p{Alnum}\\s._-]+$", message = "Title contains disallowed characters")
        String title,

        @NotBlank(message = "Secret content is required")
        @Size(max = 2000, message = "Secret content must not exceed 2000 characters")
        String secretContent
) {
}
