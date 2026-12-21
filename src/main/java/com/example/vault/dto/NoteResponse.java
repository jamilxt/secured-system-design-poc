package com.example.vault.dto;

import com.example.vault.model.VaultNote;
import java.time.Instant;

/**
 * Explicit API output projection so JPA entities are never serialized directly.
 */
public record NoteResponse(
        Long id,
        String owner,
        String title,
        String secretContent,
        Instant createdAt
) {
    public static NoteResponse from(VaultNote note) {
        return new NoteResponse(
                note.getId(),
                note.getOwner(),
                note.getTitle(),
                note.getSecretContent(),
                note.getCreatedAt()
        );
    }
}
