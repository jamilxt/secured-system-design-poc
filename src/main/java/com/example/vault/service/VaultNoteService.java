package com.example.vault.service;

import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import com.example.vault.repository.VaultNoteRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Single write path for notes: encrypt, insert, then sign the complete row.
 */
@Service
public class VaultNoteService {

    private final VaultNoteRepository repository;
    private final PqcCryptoService pqc;

    public VaultNoteService(VaultNoteRepository repository, PqcCryptoService pqc) {
        this.repository = repository;
        this.pqc = pqc;
    }

    /**
     * The signature covers the database-generated id, so the row is inserted first and signed after.
     * The transaction ensures an unsigned row is never visible to other readers.
     */
    @Transactional
    public VaultNote create(String owner, String title, String plaintextSecret, boolean adminOnly) {
        PqcCryptoService.EncryptedEnvelope env = pqc.encrypt(plaintextSecret);
        VaultNote note = repository.saveAndFlush(
                new VaultNote(owner, title, env.ciphertext(), env.kemCiphertext(), env.iv(), null, adminOnly));
        note.setPqcSignature(pqc.sign(note.integrityPayload()));
        return note;
    }
}
