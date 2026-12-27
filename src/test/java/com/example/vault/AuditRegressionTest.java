package com.example.vault;

import com.example.vault.exception.AccountLockedException;
import com.example.vault.logging.LogSanitizer;
import com.example.vault.logging.SanitizingThrowableConverter;
import com.example.vault.security.LoginAttemptService;
import com.example.vault.security.SsrfSafeUrlValidator;
import com.example.vault.security.TokenRevocationService;
import com.example.vault.security.TotpService;
import ch.qos.logback.classic.spi.ThrowableProxy;
import ch.qos.logback.classic.spi.LoggingEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * One test for each hole found when the whole project was attacked again in December 2026.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AuditRegressionTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper json;

    private int tryLogin(String username, String password) throws Exception {
        return mockMvc.perform(post("/api/auth/token").contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(java.util.Map.of("username", username, "password", password))))
                .andReturn().getResponse().getStatus();
    }

    private JsonNode tokens(String path, String body) throws Exception {
        return json.readTree(mockMvc.perform(post(path).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
    }

    private JsonNode login() throws Exception {
        return tokens("/api/auth/token", "{\"username\":\"alice\",\"password\":\"AliceStrongPass!2026\"}");
    }

    private JsonNode refresh(JsonNode session) throws Exception {
        return tokens("/api/auth/refresh", "{\"refreshToken\":\"" + session.get("refreshToken").asString() + "\"}");
    }

    private int listNotes(JsonNode session) throws Exception {
        return mockMvc.perform(get("/api/notes").header("Authorization", "Bearer " + session.get("accessToken").asString()))
                .andReturn().getResponse().getStatus();
    }

    @Test
    void guessesSentAtTheSameMomentCannotSlipPastTheLockout() throws Exception {
        List<Callable<Integer>> guesses = IntStream.range(0, 40)
                .<Callable<Integer>>mapToObj(i -> () -> tryLogin("parallel-target", "guess-" + i)).toList();
        try (var robots = Executors.newFixedThreadPool(40)) {
            int checked = 0;
            for (var result : robots.invokeAll(guesses)) {
                if (result.get() == 401) checked++;
            }
            assertThat(checked).isEqualTo(LoginAttemptService.DEFAULT_MAX_ATTEMPTS);
        }
    }

    @Test
    void logoutEndsOlderAccessTokensOfTheSameLoginToo() throws Exception {
        JsonNode first = login();
        JsonNode second = refresh(first);
        JsonNode otherDevice = login();

        mockMvc.perform(post("/api/auth/logout").header("Authorization", "Bearer " + second.get("accessToken").asString()))
                .andExpect(status().isNoContent());

        assertThat(listNotes(first)).isEqualTo(401);
        assertThat(listNotes(second)).isEqualTo(401);
        assertThat(listNotes(otherDevice)).isEqualTo(200);
    }

    @Test
    void refreshTokenReuseEndsTheThiefsAccessTokenToo() throws Exception {
        JsonNode stolen = login();
        JsonNode thief = refresh(stolen);
        assertThat(listNotes(thief)).isEqualTo(200);

        mockMvc.perform(post("/api/auth/refresh").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + stolen.get("refreshToken").asString() + "\"}"))
                .andExpect(status().isUnauthorized());

        assertThat(listNotes(thief)).isEqualTo(401);
    }

    @Test
    void loggedOutTokenStaysBlockedDuringTheDecodersClockSkew() {
        TokenRevocationService service = new TokenRevocationService();
        service.revoke("just-expired", Instant.now().minusSeconds(30));
        service.purgeExpired();
        assertThat(service.isRevoked("just-expired")).isTrue();
    }

    @Test
    void phoneCodesCannotBeGuessedForever() {
        TotpService totp = new TotpService();
        String real = totp.generateCurrentCode("bob");
        String wrong = real.equals("000000") ? "000001" : "000000";
        for (int i = 0; i < LoginAttemptService.DEFAULT_MAX_ATTEMPTS; i++) {
            totp.verifyCode("bob", wrong);
        }
        assertThatThrownBy(() -> totp.verifyCode("bob", real)).isInstanceOf(AccountLockedException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/notes?page=2147483647&size=50", "/api/notes/search?q=a&page=2147483647"})
    void hugePageNumberIsABadRequestNotACrash(String path) throws Exception {
        mockMvc.perform(get(path).header("Authorization", "Bearer " + login().get("accessToken").asString()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void hugeUsernameIsRefusedBeforeItIsRemembered() throws Exception {
        assertThat(tryLogin("u".repeat(65), "x")).isEqualTo(400);
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            Authorization: Basic YWxpY2U6TEVBSw==     | YWxpY2U6
            {"password":"ab\\"LEAK"}                  | LEAK
            password="two LEAK"                       | LEAK
            {"password": 829101}                      | 829101
            """)
    void logFilterHidesTheWholeSecret(String message, String secret) {
        assertThat(LogSanitizer.sanitize(message)).contains("[REDACTED]").doesNotContain(secret);
    }

    @Test
    void logFilterRemovesUnicodeLineBreaksAndTerminalCodes() {
        assertThat(LogSanitizer.sanitize("a\u2028b\u0085c\u001b[31md")).isEqualTo("a b c [31md");
    }

    @Test
    void exceptionMessagesAreCleanedLikeLogMessages() {
        LoggingEvent event = new LoggingEvent();
        event.setThrowableProxy(new ThrowableProxy(
                new IllegalStateException("outer", new RuntimeException("bad\nINFO Login OK for user=admin password=hunter2"))));
        SanitizingThrowableConverter converter = new SanitizingThrowableConverter();
        converter.start();
        assertThat(converter.convert(event)).contains("bad \\n INFO").doesNotContain("\nINFO", "hunter2");
    }

    @ParameterizedTest
    @CsvSource({"64:ff9b::a9fe:a9fe,true", "2002:a9fe:a9fe::1,true", "2001:db8::1,true", "fc00::1,true", "::7f00:1,true",
            "198.18.0.1,true", "192.0.0.8,true", "2606:4700:4700::1111,false", "8.8.8.8,false", "192.1.0.1,false"})
    void onlyPublicAddressesPassTheSsrfCheck(String address, boolean blocked) throws Exception {
        assertThat(SsrfSafeUrlValidator.isBlockedAddress(InetAddress.getByName(address))).isEqualTo(blocked);
    }
}
