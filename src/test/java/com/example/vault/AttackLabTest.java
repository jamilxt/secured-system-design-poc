package com.example.vault;

import com.example.vault.lab.LabDatabase;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** The lab's broken side must really be broken, and must stay out of reach of anything but the lab page. */
@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:labprofiletest;DB_CLOSE_DELAY=-1")
@AutoConfigureMockMvc
@ActiveProfiles("lab")
class AttackLabTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private LabDatabase labDatabase;

    @Test
    void labPageIsServed() throws Exception {
        mockMvc.perform(get("/lab/index.html")).andExpect(status().isOk());
    }

    @Test
    void sqlInjectionReallyLeaksTheAdminSecret() throws Exception {
        mockMvc.perform(get("/lab/broken/notes/search").param("q", "' OR 1=1 --").header("X-Attack-Lab", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].secretContent", hasItem("ROOT-MASTER-SECRET-0001")));
    }

    @Test
    void otherWebsitesCannotReachTheBrokenEndpoints() throws Exception {
        mockMvc.perform(get("/lab/broken/notes")).andExpect(status().isForbidden());
        mockMvc.perform(get("/lab/broken/notes").header("X-Attack-Lab", "1")
                        .with(request -> { request.setServerName("evil.example"); return request; }))
                .andExpect(status().isForbidden());
    }

    @Test
    void injectedSqlCannotReachDatabaseAdminFeatures() {
        assertThatThrownBy(() -> labDatabase.broken().execute("CREATE ALIAS X FOR 'java.lang.System.getProperty'"));
        assertThatThrownBy(() -> labDatabase.broken().execute("SELECT FILE_READ('/etc/hosts')"));
    }

    @Test
    void tamperToolOnlyTouchesNotesTheLabCreated() throws Exception {
        mockMvc.perform(post("/lab/support/tamper/1").param("title", "Changed").header("X-Attack-Lab", "1"))
                .andExpect(status().isNotFound());
    }

    @Test
    void securedApiStillNeedsALogin() throws Exception {
        mockMvc.perform(get("/api/notes").accept(MediaType.APPLICATION_JSON)).andExpect(status().isUnauthorized());
    }
}
