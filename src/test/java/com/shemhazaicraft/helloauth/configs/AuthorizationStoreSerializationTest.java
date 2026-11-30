package com.shemhazaicraft.helloauth.configs;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;

import java.security.Principal;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Regression guard for the passkey-login token-exchange 500: SAS stores the
 * session Authentication under the "java.security.Principal" attribute of
 * every oauth2_authorization row, and POST /oauth2/token reads it back via
 * the JDBC row mapper. If the store's Jackson setup cannot deserialize a
 * WebAuthnAuthentication, the token endpoint blows up with
 * "PolymorphicTypeValidator denied resolution" -- invisible to every test
 * that never round-trips the authorization store.
 */
@SpringBootTest
class AuthorizationStoreSerializationTest {

    @Autowired
    private OAuth2AuthorizationService authorizationService;

    @Autowired
    private RegisteredClientRepository registeredClientRepository;

    @Test
    void webauthnPrincipalSurvivesAuthorizationStoreRoundTrip() {
        RegisteredClient client =
                registeredClientRepository.findByClientId("helloauth-account");
        assertThat(client).isNotNull();

        var userEntity =
                ImmutablePublicKeyCredentialUserEntity.builder()
                        .name("serialization-canary")
                        .id(Bytes.fromBase64("00112233445566778899aabbccddeeff"))
                        .displayName("Serialization Canary")
                        .build();
        List<GrantedAuthority> authorities =
                List.of(new SimpleGrantedAuthority("ROLE_USER"));
        WebAuthnAuthentication authentication =
                new WebAuthnAuthentication(userEntity, authorities);

        String codeValue = "rt-webauthn-" + System.nanoTime();
        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(client)
                .principalName("serialization-canary")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute(Principal.class.getName(), authentication)
                .token(new OAuth2AuthorizationCode(
                        codeValue, Instant.now(), Instant.now().plusSeconds(60)))
                .build();

        authorizationService.save(authorization);
        try {
            OAuth2Authorization loaded = authorizationService.findByToken(
                    codeValue, new OAuth2TokenType("code"));
            assertThat(loaded).as("code token row must be findable").isNotNull();

            Object stored = loaded.getAttribute(Principal.class.getName());
            assertThat(stored)
                    .as("principal attribute must deserialize back")
                    .isInstanceOf(WebAuthnAuthentication.class);
            assertThat(((WebAuthnAuthentication) stored).getName())
                    .isEqualTo("serialization-canary");
            assertThat(((WebAuthnAuthentication) stored).getPrincipal())
                    .isInstanceOf(ImmutablePublicKeyCredentialUserEntity.class);
        } finally {
            authorizationService.remove(authorization);
        }
    }

    @Test
    void passwordPrincipalStillRoundTrips() {
        // Our custom row mapper must not regress the stock behavior for the
        // common case (this is the path every normal login already uses).
        RegisteredClient client =
                registeredClientRepository.findByClientId("helloauth-account");
        assertThat(client).isNotNull();

        String codeValue = "rt-password-" + System.nanoTime();
        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(client)
                .principalName("serialization-canary")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .attribute(Principal.class.getName(),
                        new org.springframework.security.authentication
                                .UsernamePasswordAuthenticationToken(
                                "serialization-canary", "ignored"))
                .token(new OAuth2AuthorizationCode(
                        codeValue, Instant.now(), Instant.now().plusSeconds(60)))
                .build();

        authorizationService.save(authorization);
        try {
            OAuth2Authorization loaded = authorizationService.findByToken(
                    codeValue, new OAuth2TokenType("code"));
            assertThat(loaded).isNotNull();
            Object storedPw = loaded.getAttribute(Principal.class.getName());
            assertThat(storedPw)
                    .isInstanceOf(org.springframework.security.authentication
                            .UsernamePasswordAuthenticationToken.class);
        } finally {
            authorizationService.remove(authorization);
        }
    }
}
