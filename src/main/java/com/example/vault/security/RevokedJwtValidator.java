package com.example.vault.security;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Spring Security {@link OAuth2TokenValidator} that rejects any JWT whose {@code jti}
 * has been revoked via {@link TokenRevocationService}, or whose login session ({@code fam}) has been
 * cancelled in {@link RefreshTokenService}.
 *
 * <p>Registered inside {@link JwtKeyConfig} so every protected endpoint automatically
 * enforces revocation before any controller code runs.
 */
public class RevokedJwtValidator implements OAuth2TokenValidator<Jwt> {

    /** Links an access token to the login session it belongs to. */
    public static final String FAMILY_CLAIM = "fam";

    private static final OAuth2Error REVOKED_ERROR = new OAuth2Error(
            "invalid_token",
            "Token has been revoked",
            null
    );

    private final TokenRevocationService revocationService;
    private final RefreshTokenService refreshTokenService;

    public RevokedJwtValidator(TokenRevocationService revocationService, RefreshTokenService refreshTokenService) {
        this.revocationService = revocationService;
        this.refreshTokenService = refreshTokenService;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt token) {
        if (revocationService.isRevoked(token.getId())
                || refreshTokenService.isFamilyRevoked(token.getClaimAsString(FAMILY_CLAIM))) {
            return OAuth2TokenValidatorResult.failure(REVOKED_ERROR);
        }
        return OAuth2TokenValidatorResult.success();
    }
}
