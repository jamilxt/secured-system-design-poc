package com.example.vault;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Demonstrates the vulnerabilities present in the Commit 1 baseline.
 */
@SpringBootTest
@AutoConfigureMockMvc
class VulnerableApiTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void unauthenticatedUserCanReadEveryoneSecrets() throws Exception {
        mockMvc.perform(get("/api/notes"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(3))))
                .andExpect(jsonPath("$[*].secretContent", hasItem("ROOT-MASTER-SECRET-0001")));
    }

    @Test
    void sqlInjectionDumpsAllRecords() throws Exception {
        mockMvc.perform(get("/api/notes/search").param("q", "' OR '1'='1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(3))));
    }

    @Test
    void massAssignmentAllowsSettingAdminOnlyFlag() throws Exception {
        mockMvc.perform(post("/api/notes")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "owner": "attacker",
                                  "title": "Injected",
                                  "secretContent": "pwned",
                                  "adminOnly": true
                                }
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.adminOnly").value(true));
    }
}
