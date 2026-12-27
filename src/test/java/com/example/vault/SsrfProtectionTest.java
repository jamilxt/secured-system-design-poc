package com.example.vault;

import com.example.vault.exception.SsrfBlockedException;
import com.example.vault.security.DnsResolver;
import com.example.vault.security.SsrfSafeUrlValidator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import java.net.InetAddress;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Verifies Lesson 16: SSRF Protection (CWE-918, OWASP Top 10:2025 A01) across scheme, allowlist, and post-DNS IP checks.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SsrfProtectionTest {

    @TestConfiguration
    static class StubDnsConfig {
        @Bean
        @Primary
        DnsResolver stubDnsResolver() {
            return host -> switch (host) {
                case "hooks.example.com" -> new InetAddress[]{InetAddress.getByName("93.184.216.34")};
                case "audit.example.com" -> new InetAddress[]{InetAddress.getByName("169.254.169.254")};
                default -> new InetAddress[]{InetAddress.getByName("93.184.216.34")};
            };
        }
    }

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

    @ParameterizedTest
    @ValueSource(strings = {
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/admin",
            "https://[::1]/admin",
            "https://10.0.0.1/internal",
            "https://172.16.0.5/internal",
            "https://192.168.1.1/router",
            "https://[fc00::1]/internal",
            "http://hooks.example.com/events",
            "https://user:pass@hooks.example.com/events",
            "https://hooks.example.com:8443/events",
            "https://evil.attacker.com/exfil"
    })
    void unsafeOutboundUrlsAreRejectedWith400(String dangerousUrl) throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");

        mockMvc.perform(post("/api/webhooks/validate")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"targetUrl":"%s","eventType":"note.created"}
                                """.formatted(dangerousUrl)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Outbound URL Blocked (SSRF Protection)"));
    }

    @Test
    void dnsRebindingFromAllowlistedHostToCloudMetadataIpIsBlocked() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");

        // audit.example.com is on the allowlist, but our stub DNS resolves it to 169.254.169.254
        mockMvc.perform(post("/api/webhooks/validate")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"targetUrl":"https://audit.example.com/hook","eventType":"note.created"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value("Target host resolves to a restricted internal or metadata IP range"));
    }

    @Test
    void allowlistedHttpsHostResolvingToPublicIpPassesValidation() throws Exception {
        String aliceToken = login("alice", "AliceStrongPass!2026");

        mockMvc.perform(post("/api/webhooks/validate")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"targetUrl":"https://hooks.example.com/vault/events","eventType":"note.created"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.host").value("hooks.example.com"))
                .andExpect(jsonPath("$.resolvedAddresses[0]").value("93.184.216.34"))
                .andExpect(jsonPath("$.redirectsDisabled").value(true));
    }

    @Test
    void unitChecksCoverPrivateIpv4AndIpv6UlaRanges() throws Exception {
        SsrfSafeUrlValidator validator = new SsrfSafeUrlValidator(
                List.of("rebind.example.com"),
                host -> new InetAddress[]{InetAddress.getByName("fc00::1")}
        );

        assertThatThrownBy(() -> validator.validate("https://rebind.example.com/hook"))
                .isInstanceOf(SsrfBlockedException.class);

        assertThat(SsrfSafeUrlValidator.isBlockedAddress(InetAddress.getByName("100.64.0.1"))).isTrue();
        assertThat(SsrfSafeUrlValidator.isBlockedAddress(InetAddress.getByName("169.254.169.254"))).isTrue();
        assertThat(SsrfSafeUrlValidator.isBlockedAddress(InetAddress.getByName("fe80::1"))).isTrue();
        assertThat(SsrfSafeUrlValidator.isBlockedAddress(InetAddress.getByName("93.184.216.34"))).isFalse();
    }
}
