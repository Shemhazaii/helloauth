package com.shemhazaicraft.helloauth.webauthn;

import com.shemhazaicraft.helloauth.configs.CorsProperties;
import com.shemhazaicraft.helloauth.configs.WebAuthnProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.security.web.webauthn.management.Webauthn4JRelyingPartyOperations;
import tools.jackson.databind.JacksonModule;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.security.web.webauthn.jackson.WebauthnJacksonModule;

import java.util.LinkedHashSet;
import java.util.Set;

@Configuration
public class WebAuthnConfig {

    @Bean
    public WebAuthnRelyingPartyOperations webAuthnRelyingPartyOperations(
            UserEntityBridgeRepository userEntities,
            JpaUserCredentialRepository userCredentials,
            WebAuthnProperties properties,
            CorsProperties corsProperties
    ) {
        // A WebAuthn ceremony's origin is the page's origin: the front-ends
        // (login page, account center) are exactly the CORS allowlist. The
        // webauthn list is an escape hatch for any additional origin.
        Set<String> allowedOrigins = new LinkedHashSet<>(corsProperties.allowedOrigins());
        allowedOrigins.addAll(properties.allowedOrigins());
        return new Webauthn4JRelyingPartyOperations(
                userEntities,
                userCredentials,
                PublicKeyCredentialRpEntity.builder()
                        .name(properties.rpName())
                        .id(properties.rpId())
                        .build(),
                allowedOrigins
        );
    }

    /**
     * Mixins so the stock MVC converters can read/write the WebAuthn API
     * records (base64url-encoded byte fields) in account endpoints.
     */
    @Bean
    public JacksonModule webauthnJacksonModule() {
        return new WebauthnJacksonModule();
    }

    public static JsonMapper webAuthnJsonMapper() {
        return JsonMapper.builder()
                .addModule(new WebauthnJacksonModule())
                .build();
    }
}
