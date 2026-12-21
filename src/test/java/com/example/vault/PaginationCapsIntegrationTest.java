package com.example.vault;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Verifies Lesson 14: OWASP API4 bounded pagination and resource consumption caps.
 */
@SpringBootTest
@AutoConfigureMockMvc
class PaginationCapsIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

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
    void oversizedOrInvalidPaginationParamsAreRejectedWith400() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");

        // size > MAX_PAGE_SIZE (50) is rejected before hitting DB or PQC decryption
        mockMvc.perform(get("/api/notes")
                        .param("page", "0")
                        .param("size", "51")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Validation Error"));

        // Extreme size attack (e.g. size=100000) is rejected
        mockMvc.perform(get("/api/notes")
                        .param("size", "100000")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isBadRequest());

        // Negative page or zero size is rejected
        mockMvc.perform(get("/api/notes")
                        .param("page", "-1")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isBadRequest());

        mockMvc.perform(get("/api/notes")
                        .param("size", "0")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isBadRequest());
    }

    @Test
    void adminAuditEndpointEnforcesSameHardPaginationCap() throws Exception {
        String adminToken = login("admin", "AdminStrongPass!2026");

        mockMvc.perform(get("/api/admin/notes")
                        .param("size", "500")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isBadRequest());

        // Valid page=0&size=2 slices accurately and sets pagination headers
        mockMvc.perform(get("/api/admin/notes")
                        .param("page", "0")
                        .param("size", "2")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(2)))
                .andExpect(header().string("X-Page", "0"))
                .andExpect(header().string("X-Page-Size", "2"))
                .andExpect(header().exists("X-Total-Count"))
                .andExpect(header().exists("X-Total-Pages"));
    }

    @Test
    void validPaginationSlicesUserNotesWithMetadataHeaders() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");

        // Ensure Alice has at least 3 notes
        for (int i = 1; i <= 2; i++) {
            mockMvc.perform(post("/api/notes")
                            .header("Authorization", "Bearer " + aliceToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"title":"Paged Note %d","secretContent":"secret-%d"}
                                    """.formatted(i, i)))
                    .andExpect(status().isCreated());
        }

        mockMvc.perform(get("/api/notes")
                        .param("page", "0")
                        .param("size", "2")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(2)))
                .andExpect(header().string("X-Page", "0"))
                .andExpect(header().string("X-Page-Size", "2"));
    }
}
