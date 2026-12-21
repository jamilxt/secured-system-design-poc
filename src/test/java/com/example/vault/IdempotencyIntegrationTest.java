package com.example.vault;

import com.example.vault.repository.VaultNoteRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Verifies Lesson 15: Idempotency-Key replay protection and conflict detection on POST /api/notes.
 */
@SpringBootTest
@AutoConfigureMockMvc
class IdempotencyIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private VaultNoteRepository repository;

    private String login(String username, String password) throws Exception {
        String body = mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"%s","password":"%s"}
                                """.formatted(username, password)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        return objectMapper.readTree(body).get("accessToken").asText();
    }

    @Test
    void replayingSameIdempotencyKeyAndPayloadReturnsOriginalNoteWithoutDuplicate() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");
        String key = "idem-" + UUID.randomUUID();
        String title = "Wire Transfer Approval " + UUID.randomUUID().toString().substring(0, 8);
        String payload = """
                {"title":"%s","secretContent":"approved-amount-50000"}
                """.formatted(title);

        long countBefore = repository.count();

        String firstBody = mockMvc.perform(post("/api/notes")
                        .header("Authorization", "Bearer " + aliceToken)
                        .header("Idempotency-Key", key)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated())
                .andExpect(header().string("Idempotency-Key", key))
                .andExpect(header().doesNotExist("Idempotency-Replayed"))
                .andReturn()
                .getResponse()
                .getContentAsString();

        Long firstId = objectMapper.readTree(firstBody).get("id").asLong();

        // Retry with the exact same key and payload -> returns original note ID, zero duplicate rows
        String secondBody = mockMvc.perform(post("/api/notes")
                        .header("Authorization", "Bearer " + aliceToken)
                        .header("Idempotency-Key", key)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated())
                .andExpect(header().string("Idempotency-Key", key))
                .andExpect(header().string("Idempotency-Replayed", "true"))
                .andReturn()
                .getResponse()
                .getContentAsString();

        Long secondId = objectMapper.readTree(secondBody).get("id").asLong();
        assertThat(secondId).isEqualTo(firstId);
        assertThat(repository.count()).isEqualTo(countBefore + 1);
    }

    @Test
    void reusingIdempotencyKeyWithDifferentPayloadReturns409Conflict() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");
        String key = "idem-conflict-" + UUID.randomUUID();

        mockMvc.perform(post("/api/notes")
                        .header("Authorization", "Bearer " + aliceToken)
                        .header("Idempotency-Key", key)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Original Payment","secretContent":"amount-100"}
                                """))
                .andExpect(status().isCreated());

        // Same key, tampered/different payload -> 409 Conflict
        mockMvc.perform(post("/api/notes")
                        .header("Authorization", "Bearer " + aliceToken)
                        .header("Idempotency-Key", key)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Original Payment","secretContent":"amount-99999"}
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.title").value("Idempotency Conflict"));
    }

    @Test
    void idempotencyKeysAreIsolatedPerAuthenticatedOwner() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");
        String bobToken = login("bob", "BobStrongPass!2026");
        String sharedKey = "shared-key-" + UUID.randomUUID();

        mockMvc.perform(post("/api/notes")
                        .header("Authorization", "Bearer " + aliceToken)
                        .header("Idempotency-Key", sharedKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Alice Scoped Note","secretContent":"alice-secret"}
                                """))
                .andExpect(status().isCreated());

        // Bob can use the same key string with his own payload without colliding with Alice
        mockMvc.perform(post("/api/notes")
                        .header("Authorization", "Bearer " + bobToken)
                        .header("Idempotency-Key", sharedKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"Bob Scoped Note","secretContent":"bob-secret"}
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.owner").value("bob"));
    }
}
