package com.example.vault;

import com.example.vault.repository.VaultNoteRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Verifies Commit 3 API-layer mitigations:
 *  - SQL Injection neutralized
 *  - Mass assignment blocked
 *  - Invalid payloads rejected with RFC 7807 ProblemDetail
 *  - Errors do not leak internal table names or stack traces
 *  - Sensitive Actuator endpoints (/actuator/env) are disabled
 */
@SpringBootTest
@AutoConfigureMockMvc
class ApiHardeningTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private VaultNoteRepository repository;

    @Test
    void sqlInjectionPayloadReturnsNoMatches() throws Exception {
        mockMvc.perform(get("/api/notes/search").param("q", "' OR '1'='1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));
    }

    @Test
    void massAssignmentCannotSetAdminOnlyOrOwner() throws Exception {
        mockMvc.perform(post("/api/notes")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "owner": "admin",
                                  "title": "Legit Note",
                                  "secretContent": "some secret",
                                  "adminOnly": true
                                }
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.owner").value("anonymous"))
                .andExpect(jsonPath("$.adminOnly").doesNotExist());

        var created = repository.findByTitleContainingIgnoreCase("Legit Note");
        assertThat(created).isNotEmpty();
        assertThat(created.getFirst().isAdminOnly()).isFalse();
    }

    @Test
    void invalidPayloadReturns400ProblemDetail() throws Exception {
        mockMvc.perform(post("/api/notes")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "title": "x",
                                  "secretContent": ""
                                }
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Validation Error"))
                .andExpect(jsonPath("$.errors", hasSize(greaterThanOrEqualTo(2))));
    }

    @Test
    void missingNoteReturns404WithoutLeakingInternals() throws Exception {
        mockMvc.perform(get("/api/notes/99999"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.detail").value("Requested resource was not found"))
                .andExpect(content().string(not(containsString("vault_notes"))));
    }

    @Test
    void sensitiveActuatorEndpointsAreNotExposed() throws Exception {
        mockMvc.perform(get("/actuator/env"))
                .andExpect(status().isNotFound());

        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.components").doesNotExist());
    }
}
