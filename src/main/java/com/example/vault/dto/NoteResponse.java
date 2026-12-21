package com.example.vault.dto;

import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import java.time.Instant;

/**
 * Explicit API output projection including PQC integrity metadata.
 */
public record NoteResponse(
        Long id,
        String owner,
        String title,
        String secretContent,
        String pqcProtection,
        String pqcSignature,
        Instant createdAt
) {
    public static NoteResponse from(VaultNote note, String decryptedSecret) {
        return new NoteResponse(
                note.getId(),
                note.getOwner(),
                note.getTitle(),
                decryptedSecret,
                PqcCryptoService.KEM_ALGORITHM + "+AES-256-GCM / " + PqcCryptoService.DSA_ALGORITHM,
                note.getPqcSignature(),
                note.getCreatedAt()
        );
    }
}
