package com.example.vault;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Verifies Lesson 12: JWT revocation on logout, refresh token rotation, and reuse detection.
 */
@SpringBootTest
@AutoConfigureMockMvc
class TokenLifecycleIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private JsonNode login(String username, String password) throws Exception {
        String body = mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"%s","password":"%s"}
                                """.formatted(username, password)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        return objectMapper.readTree(body);
    }

    @Test
    void logoutImmediatelyRevokesAccessTokenAndRefreshFamily() throws Exception {
        JsonNode initial = login("alice", "AliceStrongPass!2026");
        String accessToken = initial.get("accessToken").asText();
        String refreshToken = initial.get("refreshToken").asText();

        // Access token works before logout
        mockMvc.perform(get("/api/notes")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk());

        // Logout revokes both the JWT jti and the refresh token family
        mockMvc.perform(post("/api/auth/logout")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isNoContent());

        // Same access token is immediately rejected with 401
        mockMvc.perform(get("/api/notes")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isUnauthorized());

        // Refresh token from that session is also rejected with 401
        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(refreshToken)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refreshRotatesTokensCleanly() throws Exception {
        JsonNode initial = login("bob", "BobStrongPass!2026");
        String firstAccess = initial.get("accessToken").asText();
        String firstRefresh = initial.get("refreshToken").asText();

        String rotatedBody = mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(firstRefresh)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();

        JsonNode rotated = objectMapper.readTree(rotatedBody);
        String secondAccess = rotated.get("accessToken").asText();
        String secondRefresh = rotated.get("refreshToken").asText();

        assertThat(secondAccess).isNotEqualTo(firstAccess);
        assertThat(secondRefresh).isNotEqualTo(firstRefresh);

        // New access token works on protected endpoints
        mockMvc.perform(get("/api/notes")
                        .header("Authorization", "Bearer " + secondAccess))
                .andExpect(status().isOk());
    }

    @Test
    void replayingUsedRefreshTokenRevokesEntireTokenFamily() throws Exception {
        JsonNode initial = login("alice", "AliceStrongPass!2026");
        String token1 = initial.get("refreshToken").asText();

        // Legitimate rotation: token1 -> token2
        String rotatedBody = mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(token1)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        String token2 = objectMapper.readTree(rotatedBody).get("refreshToken").asText();

        // Attacker replays already-consumed token1 -> rejected with 401 AND revokes entire family
        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(token1)))
                .andExpect(status().isUnauthorized());

        // Even the legitimate latest token2 in that family is now rejected!
        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"refreshToken":"%s"}
                                """.formatted(token2)))
                .andExpect(status().isUnauthorized());
    }
}
