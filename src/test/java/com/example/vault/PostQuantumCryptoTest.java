package com.example.vault;

import com.example.vault.model.VaultNote;
import com.example.vault.pqc.PqcCryptoService;
import com.example.vault.repository.VaultNoteRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Verifies Java 25 LTS native Post-Quantum Cryptography (FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65).
 */
@SpringBootTest
@AutoConfigureMockMvc
class PostQuantumCryptoTest {

    @Autowired
    private PqcCryptoService pqc;

    @Autowired
    private VaultNoteRepository repository;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void mlKem768EnvelopeEncryptionRoundTripsAndHidesPlaintext() {
        String secret = "quantum-safe-api-key-2026";
        PqcCryptoService.EncryptedEnvelope envelope = pqc.encrypt(secret);

        assertThat(envelope.ciphertext()).doesNotContain(secret);
        assertThat(envelope.kemCiphertext()).isNotBlank();
        assertThat(pqc.decrypt(envelope.kemCiphertext(), envelope.iv(), envelope.ciphertext()))
                .isEqualTo(secret);
    }

    @Test
    void mlDsa65DetectsTampering() {
        String payload = "alice|Audit Record|v1";
        String signature = pqc.sign(payload);

        assertThat(pqc.verify(payload, signature)).isTrue();
        assertThat(pqc.verify(payload + "!", signature)).isFalse();
    }

    @Test
    void databaseStoresCiphertextNotPlaintextAndApiReturnsDecryptedSignedNote() throws Exception {
        String tokenBody = mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"alice","password":"AliceStrongPass!2026"}
                                """))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String aliceToken = objectMapper.readTree(tokenBody).get("accessToken").asText();

        String plaintextSecret = "super-sensitive-pqc-secret-42";
        String createBody = mockMvc.perform(post("/api/notes")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"PQC Protected Note","secretContent":"%s"}
                                """.formatted(plaintextSecret)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.secretContent").value(plaintextSecret))
                .andExpect(jsonPath("$.pqcProtection").value("ML-KEM-768+AES-256-GCM / ML-DSA-65"))
                .andExpect(jsonPath("$.pqcSignature").isNotEmpty())
                .andReturn().getResponse().getContentAsString();

        Long id = objectMapper.readTree(createBody).get("id").asLong();

        // Confirm raw DB row does NOT contain plaintext
        VaultNote dbRow = repository.findById(id).orElseThrow();
        assertThat(dbRow.getSecretContent()).doesNotContain(plaintextSecret);
        assertThat(dbRow.getKemCiphertext()).isNotBlank();
        assertThat(dbRow.getPqcSignature()).isNotBlank();

        // Confirm authorized GET verifies ML-DSA-65 signature and decrypts cleanly
        mockMvc.perform(get("/api/notes/" + id).header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.secretContent").value(plaintextSecret));

        // Confirm owner can inspect PQC envelope via X-Ray endpoint
        mockMvc.perform(get("/api/pqc/inspect/" + id).header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.kemAlgorithm").value("ML-KEM-768"))
                .andExpect(jsonPath("$.dbKemCiphertext").isNotEmpty())
                .andExpect(jsonPath("$.dbPqcSignature").isNotEmpty());

        // Confirm another user (Bob) cannot inspect Alice's PQC envelope (BOLA blocked)
        String bobTokenBody = mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"bob","password":"BobStrongPass!2026"}
                                """))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String bobToken = objectMapper.readTree(bobTokenBody).get("accessToken").asText();

        mockMvc.perform(get("/api/pqc/inspect/" + id).header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isNotFound());
    }

    @Test
    void longestAllowedMultiByteSecretIsStored() throws Exception {
        String tokenBody = mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"alice","password":"AliceStrongPass!2026"}
                                """))
                .andReturn().getResponse().getContentAsString();
        String token = objectMapper.readTree(tokenBody).get("accessToken").asText();

        String secret = "\u6f22".repeat(2000); // 3 bytes per character in UTF-8
        mockMvc.perform(post("/api/notes")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                java.util.Map.of("title", "Multi-byte secret", "secretContent", secret))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.secretContent").value(secret));
    }

    @Test
    void securityLabFrontendIsServed() throws Exception {
        mockMvc.perform(get("/index.html"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("Vault Security Console")));
    }
}
