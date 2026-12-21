package com.example.vault;

import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import com.example.vault.repository.VaultNoteRepository;
import com.example.vault.service.VaultNoteService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Simulates an attacker with direct database write access.
 */
@SpringBootTest
@Transactional
class TamperDetectionTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private VaultNoteRepository repository;

    @Autowired
    private VaultNoteService notes;

    @Autowired
    private PqcCryptoService pqc;

    @Autowired
    private jakarta.persistence.EntityManager entityManager;

    private boolean signatureIsValid(long id) {
        entityManager.flush();
        entityManager.clear();
        VaultNote row = repository.findById(id).orElseThrow();
        return pqc.verify(row.integrityPayload(), row.getPqcSignature());
    }

    @Test
    void untouchedRowVerifiesAfterReload() {
        assertThat(signatureIsValid(notes.create("alice", "Untouched", "secret", false).getId())).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "owner = 'bob'",
            "title = 'changed'",
            "admin_only = true",
            "created_at = timestamp '2001-01-01 00:00:00'",
            "iv = 'AAAAAAAAAAAAAAAA'",
            "kem_ciphertext = 'AAAA'",
            "secret_content = 'AAAA'"
    })
    void changingAnyColumnInvalidatesTheSignature(String assignment) {
        long id = notes.create("alice", "Tamper target", "secret", false).getId();
        entityManager.flush();
        jdbc.update("update vault_notes set " + assignment + " where id = ?", id);

        assertThat(signatureIsValid(id)).isFalse();
    }

    @Test
    void changingTheIdInvalidatesTheSignature() {
        long id = notes.create("alice", "Tamper target", "secret", false).getId();
        entityManager.flush();
        jdbc.update("update vault_notes set id = 999999 where id = ?", id);

        assertThat(signatureIsValid(999999)).isFalse();
    }
}
