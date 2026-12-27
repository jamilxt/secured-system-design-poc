package com.example.vault.controller;

import com.example.vault.security.JwtKeyConfig;
import com.example.vault.security.LoginAttemptService;
import com.example.vault.security.RefreshTokenService;
import com.example.vault.security.RevokedJwtValidator;
import com.example.vault.security.TokenRevocationService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

/**
 * Handles JWT issuance (with per-username brute-force lockout), refresh token rotation
 * with reuse detection, and immediate logout revocation.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private static final long ACCESS_TOKEN_TTL_SECONDS = 900; // 15-minute short-lived access token

    private final AuthenticationManager authenticationManager;
    private final JwtEncoder jwtEncoder;
    private final RefreshTokenService refreshTokenService;
    private final TokenRevocationService tokenRevocationService;
    private final LoginAttemptService loginAttemptService;

    public AuthController(
            AuthenticationManager authenticationManager,
            JwtEncoder jwtEncoder,
            RefreshTokenService refreshTokenService,
            TokenRevocationService tokenRevocationService,
            LoginAttemptService loginAttemptService
    ) {
        this.authenticationManager = authenticationManager;
        this.jwtEncoder = jwtEncoder;
        this.refreshTokenService = refreshTokenService;
        this.tokenRevocationService = tokenRevocationService;
        this.loginAttemptService = loginAttemptService;
    }

    public record LoginRequest(
            @NotBlank @Size(max = 64) String username,
            @NotBlank @Size(max = 128) String password
    ) {}

    public record RefreshRequest(
            @NotBlank @Size(max = 128) String refreshToken
    ) {}

    public record TokenResponse(
            String accessToken,
            String refreshToken,
            String tokenType,
            long expiresInSeconds,
            long refreshExpiresInSeconds
    ) {}

    @PostMapping("/token")
    public TokenResponse issueToken(@Valid @RequestBody LoginRequest request) {
        // Application-level per-username rate limit & lockout (defends against IP-rotating botnets)
        loginAttemptService.checkAllowed(request.username());

        Authentication auth;
        try {
            auth = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(request.username(), request.password())
            );
        } catch (BadCredentialsException ex) {
            loginAttemptService.recordFailure(request.username());
            throw ex;
        } catch (RuntimeException ex) {
            loginAttemptService.release(request.username());
            throw ex;
        }

        loginAttemptService.recordSuccess(request.username());

        List<String> roles = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .map(r -> r.replaceFirst("^ROLE_", ""))
                .toList();

        RefreshTokenService.IssuedRefreshToken refresh = refreshTokenService.issueFamily(auth.getName(), roles);
        String accessToken = encodeAccessToken(auth.getName(), roles, refresh.familyId());
        return new TokenResponse(
                accessToken,
                refresh.rawToken(),
                "Bearer",
                ACCESS_TOKEN_TTL_SECONDS,
                refresh.expiresInSeconds()
        );
    }

    /**
     * Rotates a valid refresh token for a fresh access token + new refresh token.
     * Replaying an already-rotated refresh token revokes the entire token family.
     */
    @PostMapping("/refresh")
    public TokenResponse refresh(@Valid @RequestBody RefreshRequest request) {
        RefreshTokenService.RotationResult rotated = refreshTokenService.rotate(request.refreshToken());
        RefreshTokenService.IssuedRefreshToken nextRefresh = rotated.refreshToken();
        String accessToken = encodeAccessToken(rotated.username(), rotated.roles(), nextRefresh.familyId());
        return new TokenResponse(
                accessToken,
                nextRefresh.rawToken(),
                "Bearer",
                ACCESS_TOKEN_TTL_SECONDS,
                nextRefresh.expiresInSeconds()
        );
    }

    /**
     * Immediately revokes the caller's current access token ({@code jti}) and its token family: the refresh
     * token and every older access token of the same login.
     */
    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@AuthenticationPrincipal Jwt jwt) {
        tokenRevocationService.revoke(jwt.getId(), jwt.getExpiresAt());
        String familyId = jwt.getClaimAsString(RevokedJwtValidator.FAMILY_CLAIM);
        if (familyId != null && !familyId.isBlank()) {
            refreshTokenService.revokeFamily(familyId);
        } else {
            refreshTokenService.revokeAllForUser(jwt.getSubject());
        }
    }

    private String encodeAccessToken(String subject, List<String> roles, String familyId) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .id(UUID.randomUUID().toString()) // Unique jti enables per-token revocation on logout
                .issuer(JwtKeyConfig.ISSUER)
                .issuedAt(now)
                .expiresAt(now.plus(ACCESS_TOKEN_TTL_SECONDS, ChronoUnit.SECONDS))
                .subject(subject)
                .claim("roles", roles)
                .claim(RevokedJwtValidator.FAMILY_CLAIM, familyId)
                .build();
        return jwtEncoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
    }
}
