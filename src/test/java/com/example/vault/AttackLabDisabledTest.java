package com.example.vault;

import com.example.vault.lab.LabDatabase;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AttackLabDisabledTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApplicationContext context;

    @Test
    void brokenEndpointsDoNotExistWithoutTheLabProfile() throws Exception {
        assertThat(context.getBeansOfType(LabDatabase.class)).isEmpty();
        mockMvc.perform(get("/lab/index.html")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/lab/broken/notes").header("X-Attack-Lab", "1")).andExpect(status().isUnauthorized());
    }
}
