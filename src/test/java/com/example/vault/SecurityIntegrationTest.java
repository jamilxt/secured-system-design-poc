package com.example.vault;

import com.example.vault.repository.VaultNoteRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * End-to-end verification of Commit 3 + Commit 4 security controls:
 *  - Deny-by-default authentication (401 without JWT)
 *  - Bad credentials return generic 401
 *  - BOLA/IDOR ownership enforcement (Alice cannot read/delete Bob's notes)
 *  - RBAC enforcement (USER gets 403 on /api/admin/notes, ADMIN gets 200)
 *  - SQLi, mass assignment, input validation, error hygiene, Actuator lockdown
 */
@SpringBootTest
@AutoConfigureMockMvc
class SecurityIntegrationTest {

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
    void unauthenticatedRequestsAreRejectedWith401() throws Exception {
        mockMvc.perform(get("/api/notes"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void invalidCredentialsReturnGeneric401() throws Exception {
        mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"alice","password":"wrong-password"}
                                """))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.detail").value("Invalid credentials"));
    }

    @Test
    void bolaIdorBlockedAliceCannotReadOrDeleteBobsNotes() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");

        // Alice only sees her own notes
        mockMvc.perform(get("/api/notes").header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].owner", everyItem(is("alice"))));

        // Find Bob's note ID and confirm Alice cannot read or delete it
        Long bobNoteId = repository.findByOwner("bob").getFirst().getId();

        mockMvc.perform(get("/api/notes/" + bobNoteId).header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/notes/" + bobNoteId).header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNotFound());
    }

    @Test
    void rbacEnforcesAdminRoleOnAuditEndpoint() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");
        String adminToken = login("admin", "AdminStrongPass!2026");

        mockMvc.perform(get("/api/admin/notes").header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/admin/notes").header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(3))));
    }

    @Test
    void sqlInjectionAndMassAssignmentRemainBlockedWhenAuthenticated() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");

        mockMvc.perform(get("/api/notes/search")
                        .param("q", "' OR '1'='1")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));

        mockMvc.perform(post("/api/notes")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "owner": "admin",
                                  "title": "Alice Secured Note",
                                  "secretContent": "my-secret",
                                  "adminOnly": true
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.owner").value("alice"))
                .andExpect(jsonPath("$.adminOnly").doesNotExist());

        var created = repository.findByOwnerAndTitleContainingIgnoreCase("alice", "Alice Secured Note");
        assertThat(created).isNotEmpty();
        assertThat(created.getFirst().isAdminOnly()).isFalse();
    }

    @Test
    void clientMistakesReturn4xxInsteadOf500() throws Exception {
        String bearer = "Bearer " + login("alice", "AliceStrongPass!2026");

        mockMvc.perform(post("/api/auth/token").contentType(MediaType.APPLICATION_JSON).content("{bad"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(post("/api/notes").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON).content("{bad"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/api/notes/abc").header("Authorization", bearer))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/api/notes/search").header("Authorization", bearer))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/api/notes/search").param("q", "a".repeat(101)).header("Authorization", bearer))
                .andExpect(status().isBadRequest());
        mockMvc.perform(put("/api/notes").header("Authorization", bearer))
                .andExpect(status().isMethodNotAllowed());
        mockMvc.perform(post("/api/notes").header("Authorization", bearer)
                        .contentType(MediaType.TEXT_PLAIN).content("hi"))
                .andExpect(status().isUnsupportedMediaType());

        // Field errors and the generic 404 body keep their existing shape
        mockMvc.perform(post("/api/notes").header("Authorization", bearer)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"title":"x","secretContent":""}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors").isNotEmpty());
        mockMvc.perform(get("/no-such-page").header("Authorization", bearer))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.detail").value("Requested resource was not found"));
    }

    @Test
    void actuatorHealthIsPublicWithoutDetailsAndEnvIsBlocked() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.components").doesNotExist());

        mockMvc.perform(get("/actuator/env"))
                .andExpect(status().isUnauthorized());
    }
}
