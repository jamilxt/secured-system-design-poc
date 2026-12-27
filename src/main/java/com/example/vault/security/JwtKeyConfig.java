package com.example.vault.security;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.*;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.UUID;

/**
 * Configures asymmetric RS256 JWT signing & verification.
 * Why RS256 instead of shared-secret HS256:
 * - Only the token issuer needs the private key; resource servers only need the public key.
 * - Strictly validates issuer ("vault-api"), expiration timestamps, and {@code jti} revocation.
 *
 * RS256 is classical cryptography: a future quantum computer could forge these tokens. They live only
 * 15 minutes, so recording them today is useless later, but the signing key itself is not post-quantum.
 *
 * NOTE: For this self-contained POC, an ephemeral 2048-bit RSA keypair is generated at startup.
 * In production, load keys from a secret manager / KMS or an external OIDC IdP (Keycloak/Auth0/Okta).
 */
@Configuration
public class JwtKeyConfig {

    public static final String ISSUER = "vault-api";

    @Bean
    KeyPair jwtRsaKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    @Bean
    JwtEncoder jwtEncoder(KeyPair jwtRsaKeyPair) {
        RSAKey jwk = new RSAKey.Builder((RSAPublicKey) jwtRsaKeyPair.getPublic())
                .privateKey((RSAPrivateKey) jwtRsaKeyPair.getPrivate())
                .keyID(UUID.randomUUID().toString())
                .build();
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(jwk)));
    }

    @Bean
    JwtDecoder jwtDecoder(
            KeyPair jwtRsaKeyPair,
            TokenRevocationService tokenRevocationService,
            RefreshTokenService refreshTokenService
    ) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey((RSAPublicKey) jwtRsaKeyPair.getPublic()).build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(ISSUER),
                new RevokedJwtValidator(tokenRevocationService, refreshTokenService)
        ));
        return decoder;
    }
}
