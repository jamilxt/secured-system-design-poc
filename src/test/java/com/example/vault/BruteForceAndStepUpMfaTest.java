package com.example.vault;

import com.example.vault.exception.AccountLockedException;
import com.example.vault.security.LoginAttemptService;
import com.example.vault.security.TotpService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.ObjectMapper;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Verifies Lesson 13: Per-username brute-force lockout and RFC 6238 TOTP step-up MFA.
 */
@SpringBootTest
@AutoConfigureMockMvc
class BruteForceAndStepUpMfaTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TotpService totpService;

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
    void loginAttemptServiceLocksAfterThresholdAndUnlocksAfterWindow() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-21T12:00:00Z"));
        Clock mutableClock = new Clock() {
            @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(java.time.ZoneId zone) { return this; }
            @Override public Instant instant() { return now.get(); }
        };

        LoginAttemptService service = new LoginAttemptService(
                mutableClock, 3, Duration.ofMinutes(5), Duration.ofMinutes(10)
        );

        service.recordFailure("charlie");
        service.recordFailure("charlie");
        service.checkAllowed("charlie"); // 2 failures: still allowed

        service.recordFailure("charlie"); // 3rd failure triggers 10-minute lockout
        assertThatThrownBy(() -> service.checkAllowed("charlie"))
                .isInstanceOf(AccountLockedException.class)
                .satisfies(ex -> assertThat(((AccountLockedException) ex).getRetryAfterSeconds()).isEqualTo(600));

        // Advance clock past lockout window -> unlocked
        now.set(now.get().plus(Duration.ofMinutes(11)));
        service.checkAllowed("charlie");

        // Successful login resets failure history
        service.recordFailure("charlie");
        service.recordSuccess("charlie");
        service.recordFailure("charlie");
        service.recordFailure("charlie");
        service.checkAllowed("charlie");
    }

    @Test
    void totpServiceAcceptsValidCodeAndRejectsInvalidOrReplayedCodes() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-21T12:00:10Z"));
        Clock mutableClock = new Clock() {
            @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(java.time.ZoneId zone) { return this; }
            @Override public Instant instant() { return now.get(); }
        };

        TotpService service = new TotpService(mutableClock);
        String validCode = service.generateCurrentCode("alice");

        assertThat(service.verifyCode("alice", "000000")).isFalse();
        assertThat(service.verifyCode("alice", "not-6d")).isFalse();
        assertThat(service.verifyCode("alice", validCode)).isTrue();
        // Replaying the exact same code within the same 30s window must fail
        assertThat(service.verifyCode("alice", validCode)).isFalse();

        // Next 30s time step issues a new accepted code
        now.set(now.get().plusSeconds(30));
        String nextCode = service.generateCurrentCode("alice");
        assertThat(service.verifyCode("alice", nextCode)).isTrue();
    }

    @Test
    void repeatedFailedLoginsTrigger429WithRetryAfterWithoutLeakingUserExistence() throws Exception {
        String targetUser = "lockout-probe-user";
        for (int i = 0; i < LoginAttemptService.DEFAULT_MAX_ATTEMPTS; i++) {
            mockMvc.perform(post("/api/auth/token")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"username":"%s","password":"wrong-password"}
                                    """.formatted(targetUser)))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.detail").value("Invalid credentials"));
        }

        // Next attempt is blocked with 429 Too Many Requests + Retry-After header
        mockMvc.perform(post("/api/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"%s","password":"wrong-password"}
                                """.formatted(targetUser)))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER))
                .andExpect(jsonPath("$.detail").value("Too many failed login attempts. Please try again later."));
    }

    @Test
    void bulkExportRequiresValidNonReplayedTotpStepUpCode() throws Exception {
        String bobToken = login("bob", "BobStrongPass!2026");

        // Missing header -> 403 step_up_required
        mockMvc.perform(post("/api/notes/export")
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("step_up_required"));

        // Invalid code -> 403
        mockMvc.perform(post("/api/notes/export")
                        .header("Authorization", "Bearer " + bobToken)
                        .header("X-Step-Up-Code", "123456"))
                .andExpect(status().isForbidden());

        // Valid RFC 6238 TOTP code -> 200 OK with Bob's decrypted notes
        String validTotp = totpService.generateCurrentCode("bob");
        mockMvc.perform(post("/api/notes/export")
                        .header("Authorization", "Bearer " + bobToken)
                        .header("X-Step-Up-Code", validTotp))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].owner", everyItem(is("bob"))));

        // Replaying the same TOTP code immediately -> 403 Forbidden
        mockMvc.perform(post("/api/notes/export")
                        .header("Authorization", "Bearer " + bobToken)
                        .header("X-Step-Up-Code", validTotp))
                .andExpect(status().isForbidden());
    }
}
