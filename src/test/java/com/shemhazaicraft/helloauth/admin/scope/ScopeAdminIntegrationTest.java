package com.shemhazaicraft.helloauth.admin.scope;

import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.ObjectMapper;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class ScopeAdminIntegrationTest {

    private static final String TEST_SCOPE = "e2e-scope";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    @Order(0)
    void removeLeftoverTestScopes() {
        jdbcTemplate.update("DELETE FROM scope_catalog WHERE name = ?", TEST_SCOPE);
    }

    private RequestPostProcessor adminJwt() {
        return jwt().jwt(jwt -> jwt.claim("sub", "admin"))
                .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"),
                        new SimpleGrantedAuthority("ROLE_USER"));
    }

    @Test
    @Order(1)
    void anonymousAndNonAdminAreRejected() throws Exception {
        mockMvc.perform(get("/api/v1/admin/scopes"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/admin/scopes")
                        .with(jwt().jwt(jwt -> jwt.claim("sub", "someone"))
                                .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    @Order(2)
    void builtInScopesAreSeededWithUsageCounts() throws Exception {
        String body = mockMvc.perform(get("/api/v1/admin/scopes").with(adminJwt()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        List<ScopeAdminResponse> scopes =
                objectMapper.readValue(body, objectMapper.getTypeFactory()
                        .constructCollectionType(List.class, ScopeAdminResponse.class));

        ScopeAdminResponse openid = scopes.stream()
                .filter(s -> s.name().equals("openid")).findFirst().orElseThrow();
        ScopeAdminResponse profile = scopes.stream()
                .filter(s -> s.name().equals("profile")).findFirst().orElseThrow();
        ScopeAdminResponse email = scopes.stream()
                .filter(s -> s.name().equals("email")).findFirst().orElseThrow();

        assertThat(openid.builtin()).isTrue();
        assertThat(openid.description()).isNotBlank();
        assertThat(profile.builtin()).isTrue();
        assertThat(email.builtin()).isTrue();

        // openid is used by all four seeded clients
        assertThat(openid.usedByClientIds()).hasSize(4);
    }

    @Test
    @Order(3)
    void createUpdateAndValidateCustomScope() throws Exception {
        mockMvc.perform(post("/api/v1/admin/scopes")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name": "e2e-scope", "description": "E2E test scope"}
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value(TEST_SCOPE))
                .andExpect(jsonPath("$.builtin").value(false));

        // duplicate
        mockMvc.perform(post("/api/v1/admin/scopes")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name": "e2e-scope", "description": "dup"}
                                """))
                .andExpect(status().isConflict());

        // invalid names
        for (String bad : List.of("E2E-Upper", "has space", "1starts-with-digit", "")) {
            mockMvc.perform(post("/api/v1/admin/scopes")
                            .with(adminJwt())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"name\": \"" + bad + "\"}"))
                    .andExpect(status().isBadRequest());
        }

        // update description
        mockMvc.perform(put("/api/v1/admin/scopes/" + TEST_SCOPE)
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"description": "Updated E2E description"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.description").value("Updated E2E description"));

        // unknown scope on client create is rejected
        mockMvc.perform(post("/api/v1/admin/clients")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "clientId": "e2e-bad-scope-client",
                                  "clientName": "Bad Scope Client",
                                  "authorizationGrantTypes": ["client_credentials"],
                                  "clientAuthenticationMethods": ["client_secret_basic"],
                                  "scopes": ["totally-unknown-scope"]
                                }
                                """))
                .andExpect(status().isBadRequest());

        // the custom scope itself is still assignable
        mockMvc.perform(post("/api/v1/admin/clients")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "clientId": "e2e-bad-scope-client",
                                  "clientName": "Bad Scope Client",
                                  "authorizationGrantTypes": ["client_credentials"],
                                  "clientAuthenticationMethods": ["client_secret_basic"],
                                  "scopes": ["e2e-scope"]
                                }
                                """))
                .andExpect(status().isCreated());
    }

    @Test
    @Order(4)
    void deleteGuards() throws Exception {
        // built-in cannot be deleted
        mockMvc.perform(delete("/api/v1/admin/scopes/openid").with(adminJwt()))
                .andExpect(status().isBadRequest());

        // in-use cannot be deleted (assigned in order 3)
        mockMvc.perform(delete("/api/v1/admin/scopes/" + TEST_SCOPE).with(adminJwt()))
                .andExpect(status().isConflict());

        // remove the client, then the scope deletes cleanly
        List<String> ids = jdbcTemplate.queryForList(
                "SELECT id FROM oauth2_registered_client WHERE client_id = 'e2e-bad-scope-client'",
                String.class);
        for (String id : ids) {
            jdbcTemplate.update("DELETE FROM oauth2_authorization WHERE registered_client_id = ?", id);
            jdbcTemplate.update("DELETE FROM oauth2_authorization_consent WHERE registered_client_id = ?", id);
            jdbcTemplate.update("DELETE FROM oauth2_registered_client WHERE id = ?", id);
        }

        mockMvc.perform(delete("/api/v1/admin/scopes/" + TEST_SCOPE).with(adminJwt()))
                .andExpect(status().isNoContent());

        mockMvc.perform(delete("/api/v1/admin/scopes/" + TEST_SCOPE).with(adminJwt()))
                .andExpect(status().isNotFound());
    }

    @Test
    @Order(5)
    void publicScopesEndpointIsAnonymousReadable() throws Exception {
        mockMvc.perform(get("/api/v1/public/scopes"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].name").exists())
                .andExpect(jsonPath("$[0].description").exists())
                // no usage data in the public payload
                .andExpect(jsonPath("$[0].usedByClientIds").doesNotExist())
                .andExpect(jsonPath("$[0].builtin").doesNotExist());
    }
}
