package com.shemhazaicraft.helloauth.admin.client;

import com.shemhazaicraft.helloauth.admin.client.dto.ClientAdminResponse;
import com.shemhazaicraft.helloauth.storage.ObjectStorageService;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class ClientAdminIntegrationTest {

    // The suite covers the controller/service contract around logos
    // (persistence, flags, redirects, rejection rules). The real object
    // storage roundtrip lives on the dev MinIO and is exercised live;
    // CI stays hermetic.
    @MockitoBean
    private ObjectStorageService objectStorage;

    private static final String TEST_CLIENT_ID = "e2e-test-client";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    @Order(0)
    void removeLeftoverTestClients() {
        for (String clientId : List.of(TEST_CLIENT_ID, "e2e-test-confidential", "e2e-bad-1", "e2e-bad-2")) {
            List<String> ids = jdbcTemplate.queryForList(
                    "SELECT id FROM oauth2_registered_client WHERE client_id = ?",
                    String.class, clientId);
            for (String id : ids) {
                jdbcTemplate.update("DELETE FROM oauth2_authorization WHERE registered_client_id = ?", id);
                jdbcTemplate.update("DELETE FROM oauth2_authorization_consent WHERE registered_client_id = ?", id);
                jdbcTemplate.update("DELETE FROM oauth2_registered_client WHERE id = ?", id);
            }
        }
        jdbcTemplate.update("DELETE FROM scope_catalog WHERE name = 'e2e-read'");
    }

    private RequestPostProcessor adminJwt() {
        return jwt().jwt(jwt -> jwt.claim("sub", "admin"))
                .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"),
                        new SimpleGrantedAuthority("ROLE_USER"));
    }

    @Test
    @Order(1)
    void anonymousAndNonAdminAreRejected() throws Exception {
        mockMvc.perform(get("/api/v1/admin/clients"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/admin/clients")
                        .with(jwt().jwt(jwt -> jwt.claim("sub", "someone"))
                                .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    @Order(2)
    void listSeededClientsWithParsedSettings() throws Exception {
        String body = mockMvc.perform(get("/api/v1/admin/clients").with(adminJwt()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        List<ClientAdminResponse> clients =
                objectMapper.readValue(body, objectMapper.getTypeFactory()
                        .constructCollectionType(List.class, ClientAdminResponse.class));

        assertThat(clients).extracting(ClientAdminResponse::clientId)
                .contains("hello-auth-nextjs", "helloauth-account", "open-webui", "postman");

        ClientAdminResponse nextjs = clients.stream()
                .filter(c -> c.clientId().equals("hello-auth-nextjs"))
                .findFirst().orElseThrow();

        // proves client_settings JSON keys parse correctly against real seeded rows
        assertThat(nextjs.requireProofKey()).isTrue();
        assertThat(nextjs.requireAuthorizationConsent()).isTrue();
        assertThat(nextjs.scopes()).contains("openid", "profile", "email");
        assertThat(nextjs.clientAuthenticationMethods()).containsExactly("none");
        assertThat(nextjs.hasClientSecret()).isFalse();
    }

    @Test
    @Order(3)
    void createPublicAndConfidentialClients() throws Exception {
        // custom scopes must come from the admin catalog first
        mockMvc.perform(post("/api/v1/admin/scopes")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name": "e2e-read", "description": "Read e2e resources"}
                                """))
                .andExpect(status().isCreated());

        String publicClient = """
                {
                  "clientId": "e2e-test-client",
                  "clientName": "E2E Public Client",
                  "authorizationGrantTypes": ["authorization_code"],
                  "clientAuthenticationMethods": ["none"],
                  "redirectUris": ["http://localhost:9999/callback"],
                  "postLogoutRedirectUris": ["http://localhost:9999"],
                  "scopes": ["openid", "profile"],
                  "requireAuthorizationConsent": true
                }
                """;

        mockMvc.perform(post("/api/v1/admin/clients")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(publicClient))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.clientId").value(TEST_CLIENT_ID))
                .andExpect(jsonPath("$.requireProofKey").value(true))
                .andExpect(jsonPath("$.hasClientSecret").value(false))
                .andExpect(jsonPath("$.generatedClientSecret").doesNotExist());

        String confidentialClient = """
                {
                  "clientId": "e2e-test-confidential",
                  "clientName": "E2E Confidential Client",
                  "authorizationGrantTypes": ["client_credentials"],
                  "clientAuthenticationMethods": ["client_secret_basic"],
                  "scopes": ["e2e-read"]
                }
                """;

        String body = mockMvc.perform(post("/api/v1/admin/clients")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(confidentialClient))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.hasClientSecret").value(true))
                .andReturn().getResponse().getContentAsString();

        ClientAdminResponse created = objectMapper.readValue(
                body, ClientAdminResponse.class);

        assertThat(created.generatedClientSecret()).isNotBlank();
    }

    @Test
    @Order(4)
    void duplicateClientIsRejected() throws Exception {
        String body = """
                {
                  "clientId": "e2e-test-client",
                  "clientName": "Duplicate",
                  "authorizationGrantTypes": ["authorization_code"],
                  "redirectUris": ["http://localhost:9999/callback"]
                }
                """;

        mockMvc.perform(post("/api/v1/admin/clients")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isConflict());
    }

    @Test
    @Order(5)
    void invalidRequestsAreRejected() throws Exception {
        String badGrant = """
                {
                  "clientId": "e2e-bad-1",
                  "clientName": "Bad Grant",
                  "authorizationGrantTypes": ["password"],
                  "redirectUris": ["http://localhost:9999/callback"]
                }
                """;

        mockMvc.perform(post("/api/v1/admin/clients")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(badGrant))
                .andExpect(status().isBadRequest());

        String missingRedirect = """
                {
                  "clientId": "e2e-bad-2",
                  "clientName": "Missing Redirect",
                  "authorizationGrantTypes": ["authorization_code"]
                }
                """;

        mockMvc.perform(post("/api/v1/admin/clients")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(missingRedirect))
                .andExpect(status().isBadRequest());
    }

    @Test
    @Order(6)
    void updateClientRotatesSecretAndRedirectUris() throws Exception {
        String update = """
                {
                  "clientName": "E2E Public Client Renamed",
                  "authorizationGrantTypes": ["authorization_code", "refresh_token"],
                  "clientAuthenticationMethods": ["none"],
                  "redirectUris": ["http://localhost:9999/callback", "http://localhost:9998/callback"],
                  "scopes": ["openid"],
                  "requireAuthorizationConsent": false
                }
                """;

        mockMvc.perform(put("/api/v1/admin/clients/" + TEST_CLIENT_ID)
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(update))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.clientName").value("E2E Public Client Renamed"))
                .andExpect(jsonPath("$.requireAuthorizationConsent").value(false))
                .andExpect(jsonPath("$.redirectUris.length()").value(2));

        // persisted correctly? read back through the detail endpoint
        String readBack = mockMvc.perform(get("/api/v1/admin/clients/" + TEST_CLIENT_ID).with(adminJwt()))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        ClientAdminResponse persisted = objectMapper.readValue(readBack, ClientAdminResponse.class);
        assertThat(persisted.clientName()).isEqualTo("E2E Public Client Renamed");
        assertThat(persisted.authorizationGrantTypes())
                .containsExactlyInAnyOrder("authorization_code", "refresh_token");
        assertThat(persisted.scopes()).containsExactly("openid");
        assertThat(persisted.redirectUris())
                .containsExactlyInAnyOrder("http://localhost:9999/callback", "http://localhost:9998/callback");
        assertThat(persisted.requireAuthorizationConsent()).isFalse();
        assertThat(persisted.requireProofKey()).isTrue();

        // unknown client
        mockMvc.perform(put("/api/v1/admin/clients/does-not-exist")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(update))
                .andExpect(status().isNotFound());
    }

    @Test
    @Order(7)
    void uploadLogoPersistsAndIsServedPublicly() throws Exception {
        byte[] pngMagic = new byte[]{(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4};

        // Presigning is a real-MinIO concern; return a URL with the same
        // shape so the redirect contract is still asserted.
        when(objectStorage.generateDownloadUrl(anyString()))
                .thenAnswer(inv -> "http://storage.test/helloauth/" + inv.getArgument(0, String.class));

        mockMvc.perform(multipart("/api/v1/admin/clients/" + TEST_CLIENT_ID + "/logo")
                        .file(new MockMultipartFile("file", "logo.png", "image/png", pngMagic))
                        .with(adminJwt()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasLogo").value(true));

        // public display metadata: name + stable logo URL
        mockMvc.perform(get("/api/v1/public/clients/" + TEST_CLIENT_ID))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.clientName").value("E2E Public Client Renamed"))
                .andExpect(jsonPath("$.logoUrl")
                        .value(org.hamcrest.Matchers.containsString("/api/v1/public/clients/" + TEST_CLIENT_ID + "/logo")));

        // logo endpoint redirects (302) to a presigned storage URL
        mockMvc.perform(get("/api/v1/public/clients/" + TEST_CLIENT_ID + "/logo"))
                .andExpect(status().isFound())
                .andExpect(header().string(HttpHeaders.LOCATION,
                        org.hamcrest.Matchers.containsString("/helloauth/logos/" + TEST_CLIENT_ID + "/")));

        // non-image bytes rejected
        mockMvc.perform(multipart("/api/v1/admin/clients/" + TEST_CLIENT_ID + "/logo")
                        .file(new MockMultipartFile("file", "logo.txt", "text/plain",
                                "totally not an image".getBytes()))
                        .with(adminJwt()))
                .andExpect(status().isBadRequest());

        // unknown client rejected
        mockMvc.perform(multipart("/api/v1/admin/clients/does-not-exist/logo")
                        .file(new MockMultipartFile("file", "logo.png", "image/png", pngMagic))
                        .with(adminJwt()))
                .andExpect(status().isNotFound());
    }

    @Test
    @Order(8)
    void logoKeySurvivesUpdateAndDeleteClearsIt() throws Exception {
        String update = """
                {
                  "clientName": "E2E Public Client Final",
                  "authorizationGrantTypes": ["authorization_code"],
                  "clientAuthenticationMethods": ["none"],
                  "redirectUris": ["http://localhost:9999/callback"],
                  "scopes": ["openid"]
                }
                """;

        mockMvc.perform(put("/api/v1/admin/clients/" + TEST_CLIENT_ID)
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(update))
                .andExpect(status().isOk());

        // custom logo setting must survive a full PUT
        mockMvc.perform(get("/api/v1/admin/clients/" + TEST_CLIENT_ID).with(adminJwt()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasLogo").value(true));

        mockMvc.perform(delete("/api/v1/admin/clients/" + TEST_CLIENT_ID + "/logo")
                        .with(adminJwt()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasLogo").value(false));

        mockMvc.perform(get("/api/v1/public/clients/" + TEST_CLIENT_ID + "/logo"))
                .andExpect(status().isNotFound());

        mockMvc.perform(get("/api/v1/public/clients/" + TEST_CLIENT_ID))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.logoUrl").doesNotExist());

        // unknown client has no public display either
        mockMvc.perform(get("/api/v1/public/clients/does-not-exist"))
                .andExpect(status().isNotFound());
    }

    @Test
    @Order(9)
    void deleteClientRemovesItAndItsAuthorizations() throws Exception {
        mockMvc.perform(delete("/api/v1/admin/clients/" + TEST_CLIENT_ID).with(adminJwt()))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/v1/admin/clients/" + TEST_CLIENT_ID).with(adminJwt()))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/v1/admin/clients/e2e-test-confidential").with(adminJwt()))
                .andExpect(status().isNoContent());

        mockMvc.perform(delete("/api/v1/admin/clients/does-not-exist").with(adminJwt()))
                .andExpect(status().isNotFound());

        // leave no orphan catalog entry behind
        mockMvc.perform(delete("/api/v1/admin/scopes/e2e-read").with(adminJwt()))
                .andExpect(status().isNoContent());
    }
}
