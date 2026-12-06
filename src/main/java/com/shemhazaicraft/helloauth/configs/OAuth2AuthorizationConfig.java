package com.shemhazaicraft.helloauth.configs;

import com.shemhazaicraft.helloauth.session.RefreshRaceToleranceAuthorizationService;
import com.shemhazaicraft.helloauth.session.SessionRecordingAuthorizationService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.jackson.SecurityJacksonModules;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.webauthn.jackson.WebauthnJacksonModule;
import tools.jackson.databind.DefaultTyping;
import tools.jackson.databind.JacksonModule;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

@Configuration
public class OAuth2AuthorizationConfig {

    @Bean
    public OAuth2AuthorizationService authorizationService(
            JdbcTemplate jdbcTemplate,
            RegisteredClientRepository registeredClientRepository,
            @Value("${helloauth.tokens.refresh-reuse-grace:90s}") Duration refreshReuseGrace
    ) {
        JdbcOAuth2AuthorizationService jdbcService =
                new JdbcOAuth2AuthorizationService(jdbcTemplate, registeredClientRepository);
        JsonMapper jsonMapper = securityJsonMapperWithWebauthn();
        jdbcService.setAuthorizationRowMapper(
                new JdbcOAuth2AuthorizationService.JsonMapperOAuth2AuthorizationRowMapper(
                        registeredClientRepository, jsonMapper));
        // Same mapper on the write side: WebauthnJacksonModule's mixins define
        // a wire format (e.g. Bytes as base64), so read and write must agree.
        jdbcService.setAuthorizationParametersMapper(
                new JdbcOAuth2AuthorizationService.JsonMapperOAuth2AuthorizationParametersMapper(
                        jsonMapper));
        return new RefreshRaceToleranceAuthorizationService(
                new SessionRecordingAuthorizationService(jdbcService, jdbcTemplate),
                jdbcTemplate, refreshReuseGrace);
    }

    /**
     * Spring Security 7.1.1 gap: SecurityJacksonModules.getModules() never
     * registers WebauthnJacksonModule, so after a passkey login the
     * "java.security.Principal" attribute (a WebAuthnAuthentication) saved in
     * every oauth2_authorization row fails to deserialize on read-back --
     * POST /oauth2/token then 500s with "PolymorphicTypeValidator denied
     * resolution". Re-add the official module (mixins + its own PTV rules)
     * on top of the standard module set, per the documented two-arg
     * getModules(classLoader, ptvBuilder) recipe.
     */
    static JsonMapper securityJsonMapperWithWebauthn() {
        BasicPolymorphicTypeValidator.Builder ptv = BasicPolymorphicTypeValidator.builder();
        List<JacksonModule> modules = new ArrayList<>(SecurityJacksonModules.getModules(
                OAuth2AuthorizationConfig.class.getClassLoader(), ptv));
        WebauthnJacksonModule webauthn = new WebauthnJacksonModule();
        webauthn.configurePolymorphicTypeValidator(ptv);
        modules.add(webauthn);
        return JsonMapper.builder()
                .addModules(modules)
                .activateDefaultTyping(ptv.build(),
                        DefaultTyping.NON_FINAL,
                        com.fasterxml.jackson.annotation.JsonTypeInfo.As.PROPERTY)
                .build();
    }

    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService(
            JdbcTemplate jdbcTemplate,
            RegisteredClientRepository registeredClientRepository
    ) {
        return new JdbcOAuth2AuthorizationConsentService(
                jdbcTemplate,
                registeredClientRepository
        );
    }
}
