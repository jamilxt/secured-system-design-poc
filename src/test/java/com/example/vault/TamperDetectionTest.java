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
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Simulates an attacker with direct database write access.
 */
@SpringBootTest
@AutoConfigureMockMvc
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

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private org.springframework.security.oauth2.jwt.JwtEncoder jwtEncoder;

    private String bearerFor(String user) {
        var claims = org.springframework.security.oauth2.jwt.JwtClaimsSet.builder()
                .issuer(com.example.vault.security.JwtKeyConfig.ISSUER)
                .subject(user)
                .expiresAt(java.time.Instant.now().plusSeconds(60))
                .build();
        return "Bearer " + jwtEncoder.encode(
                org.springframework.security.oauth2.jwt.JwtEncoderParameters.from(claims)).getTokenValue();
    }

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

    @ParameterizedTest
    @ValueSource(strings = {"title = 'changed'", "pqc_signature = null"})
    void oneTamperedRowIsFlaggedWithoutHidingTheOthers(String assignment) throws Exception {
        long good = notes.create("carol", "Good note", "good-secret", false).getId();
        long bad = notes.create("carol", "Bad note", "bad-secret", false).getId();
        entityManager.flush();
        jdbc.update("update vault_notes set " + assignment + " where id = ?", bad);
        entityManager.clear();

        mockMvc.perform(get("/api/notes").header("Authorization", bearerFor("carol")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id == " + good + ")].secretContent", contains("good-secret")))
                .andExpect(jsonPath("$[?(@.id == " + bad + ")].integrityVerified", contains(false)))
                .andExpect(jsonPath("$[?(@.id == " + bad + ")].secretContent", hasItem((Object) null)));

        mockMvc.perform(get("/api/notes/" + bad).header("Authorization", bearerFor("carol")))
                .andExpect(status().isInternalServerError());
    }
}
