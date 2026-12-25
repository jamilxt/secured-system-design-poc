package com.example.vault.dto;

import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import java.time.Instant;

/**
 * Explicit API output projection including PQC integrity metadata.
 * When integrityVerified is false the secret is withheld and the other fields must not be trusted.
 */
public record NoteResponse(
        Long id,
        String owner,
        String title,
        String secretContent,
        String pqcProtection,
        String pqcSignature,
        boolean integrityVerified,
        Instant createdAt
) {
    public static NoteResponse from(VaultNote note, String decryptedSecret) {
        return build(note, decryptedSecret, true);
    }

    public static NoteResponse tampered(VaultNote note) {
        return build(note, null, false);
    }

    private static NoteResponse build(VaultNote note, String decryptedSecret, boolean integrityVerified) {
        return new NoteResponse(
                note.getId(),
                note.getOwner(),
                note.getTitle(),
                decryptedSecret,
                PqcCryptoService.KEM_ALGORITHM + "+AES-256-GCM / " + PqcCryptoService.DSA_ALGORITHM,
                note.getPqcSignature(),
                integrityVerified,
                note.getCreatedAt()
        );
    }
}
