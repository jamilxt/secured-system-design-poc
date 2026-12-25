package com.example.vault.lab;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.InetAddress;
import java.util.Set;

/**
 * Attack Lab: runs deliberately broken endpoints next to the secured API so both can be attacked live.
 *
 * <p>The broken code must never be reachable by anyone else, so:
 * <ul>
 *   <li>it exists only when the {@code lab} profile is active;</li>
 *   <li>the app refuses to start with that profile unless it listens on this computer only;</li>
 *   <li>broken endpoints need the {@code X-Attack-Lab} header, which another website open in the
 *       same browser cannot send;</li>
 *   <li>they use their own fake database and never touch the real vault.</li>
 * </ul>
 */
@Configuration
@Profile("lab")
public class LabConfig {

    static final String LAB_HEADER = "X-Attack-Lab";

    LabConfig(@Value("${server.address:}") String serverAddress) throws IOException {
        if (serverAddress.isBlank() || !InetAddress.getByName(serverAddress).isLoopbackAddress()) {
            throw new IllegalStateException(
                    "The lab profile runs deliberately vulnerable code. It only starts when server.address is 127.0.0.1");
        }
    }

    @Bean
    @Order(1)
    SecurityFilterChain labFilterChain(HttpSecurity http) throws Exception {
        return http
                .securityMatcher("/lab/**")
                .csrf(csrf -> csrf.disable())
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .addFilterBefore(new LocalLabFilter(), AuthorizationFilter.class)
                .build();
    }

    /** Keeps other machines and other websites away from the broken endpoints. */
    static final class LocalLabFilter extends OncePerRequestFilter {

        private static final Set<String> LOCAL_HOSTS = Set.of("localhost", "127.0.0.1", "::1", "[::1]");

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String path = request.getRequestURI();
            boolean needsHeader = path.startsWith("/lab/broken/") || path.startsWith("/lab/support/");
            boolean allowed = LOCAL_HOSTS.contains(request.getServerName())
                    && (!needsHeader || request.getHeader(LAB_HEADER) != null);
            if (!allowed) {
                response.sendError(HttpServletResponse.SC_FORBIDDEN);
                return;
            }
            chain.doFilter(request, response);
        }
    }
}
