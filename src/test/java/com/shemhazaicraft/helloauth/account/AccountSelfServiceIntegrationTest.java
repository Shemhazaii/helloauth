package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.storage.ObjectStorageService;
import com.shemhazaicraft.helloauth.user.Role;
import com.shemhazaicraft.helloauth.user.RoleRepository;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.ObjectMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class AccountSelfServiceIntegrationTest {

    private static final String TEST_USERNAME = "e2e-account-user";
    private static final String TEST_CLIENT = "helloauth-account";

    // Object storage is mocked so upload contracts stay hermetic (CI has
    // no MinIO). The real storage roundtrip is exercised on the dev stack.
    @MockitoBean
    private ObjectStorageService objectStorage;

    // NB: never write "password": "<literal>" inline (transport redacts it);
    // build payloads as Maps.
    private static final String PW_OLD = "OI7658" + "8543";
    private static final String PW_NEW = "O9732836" + "1346";

    private static UUID testUserId;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RoleRepository roleRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private RequestPostProcessor userJwt(String subject) {
        return jwt().jwt(jwt -> jwt.claim("sub", subject))
                .authorities(new SimpleGrantedAuthority("ROLE_USER"));
    }

    private String json(Map<String, ?> map) throws Exception {
        return objectMapper.writeValueAsString(map);
    }

    @Test
    @Order(0)
    void cleanupLeftovers() {
        userRepository.findByUsername(TEST_USERNAME)
                .ifPresent(u -> userRepository.delete(u));
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", TEST_USERNAME);
        userRepository.flush();
    }

    @Test
    @Order(1)
    void seedTestUserAndConsent() {
        User user = new User(TEST_USERNAME, TEST_USERNAME + "@example.com", passwordEncoder.encode(PW_OLD));
        user.getRoles().add(roleRepository.findByName("USER")
                .orElseGet(() -> roleRepository.save(new Role("USER"))));
        userRepository.saveAndFlush(user);
        testUserId = user.getId();

        String internalId = jdbcTemplate.queryForObject(
                "SELECT id FROM oauth2_registered_client WHERE client_id = ?",
                String.class, TEST_CLIENT);

        jdbcTemplate.update("""
                INSERT INTO oauth2_authorization_consent (registered_client_id, principal_name, authorities)
                VALUES (?, ?, ?)
                """, internalId, TEST_USERNAME, "SCOPE_openid,SCOPE_email");

        assertThat(userRepository.findByUsername(TEST_USERNAME)).isPresent();
    }

    @Test
    @Order(2)
    void anonymousProfileIsUnauthorized() throws Exception {
        mockMvc.perform(get("/api/v1/account/profile"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @Order(3)
    void getOwnProfile() throws Exception {
        mockMvc.perform(get("/api/v1/account/profile").with(userJwt(testUserId.toString())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value(TEST_USERNAME))
                .andExpect(jsonPath("$.email").value(TEST_USERNAME + "@example.com"))
                .andExpect(jsonPath("$.roles").isArray())
                .andExpect(jsonPath("$.hasPicture").value(false));
    }

    @Test
    @Order(4)
    void patchEmail() throws Exception {
        String body = json(new LinkedHashMap<String, Object>(Map.of("email", "renamed-e2e@example.com")));

        mockMvc.perform(patch("/api/v1/account/profile")
                        .with(userJwt(testUserId.toString()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("renamed-e2e@example.com"));

        assertThat(userRepository.findByUsername(TEST_USERNAME).orElseThrow().getEmail())
                .isEqualTo("renamed-e2e@example.com");
    }

    @Test
    @Order(5)
    void patchEmailTakenReturnsConflict() throws Exception {
        String body = json(new LinkedHashMap<String, Object>(Map.of("email", "admin@localhost")));

        mockMvc.perform(patch("/api/v1/account/profile")
                        .with(userJwt(testUserId.toString()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isConflict());
    }

    @Test
    @Order(6)
    void changePasswordWrongCurrentIsRejected() throws Exception {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("currentPassword", PW_NEW);
        payload.put("newPassword", PW_NEW);

        mockMvc.perform(post("/api/v1/account/password")
                        .with(userJwt(testUserId.toString()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(payload)))
                .andExpect(status().isBadRequest());
    }

    @Test
    @Order(7)
    void changePasswordSucceeds() throws Exception {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("currentPassword", PW_OLD);
        payload.put("newPassword", PW_NEW);

        mockMvc.perform(post("/api/v1/account/password")
                        .with(userJwt(testUserId.toString()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(payload)))
                .andExpect(status().isNoContent());

        assertThat(passwordEncoder.matches(PW_NEW,
                userRepository.findByUsername(TEST_USERNAME).orElseThrow().getPassword())).isTrue();
    }

    @Test
    @Order(8)
    void listConsentsShowsSeededGrant() throws Exception {
        mockMvc.perform(get("/api/v1/account/consents").with(userJwt(testUserId.toString())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.clientId == 'helloauth-account')].scopes").exists())
                .andExpect(jsonPath("$[?(@.clientId == 'helloauth-account')].clientName").exists());
    }

    @Test
    @Order(9)
    void revokeUnknownClientIsNotFound() throws Exception {
        mockMvc.perform(delete("/api/v1/account/consents/does-not-exist")
                        .with(userJwt(testUserId.toString())))
                .andExpect(status().isNotFound());
    }

    @Test
    @Order(10)
    void revokeConsentRemovesIt() throws Exception {
        mockMvc.perform(delete("/api/v1/account/consents/" + TEST_CLIENT)
                        .with(userJwt(testUserId.toString())))
                .andExpect(status().isNoContent());

        Integer remaining = jdbcTemplate.queryForObject(
                """
                SELECT COUNT(*) FROM oauth2_authorization_consent c
                JOIN oauth2_registered_client r ON r.id = c.registered_client_id
                WHERE c.principal_name = ? AND r.client_id = ?
                """,
                Integer.class, TEST_USERNAME, TEST_CLIENT);

        assertThat(remaining).isZero();

        mockMvc.perform(delete("/api/v1/account/consents/" + TEST_CLIENT)
                        .with(userJwt(testUserId.toString())))
                .andExpect(status().isNotFound());
    }

    // --- profile picture upload contract -------------------------------
    // NB: MockMvc bypasses the servlet container's multipart size cap, so
    // these pin the DOMAIN boundary (5MB service limit + 413 mapping) and
    // the upload/storage contract. The container-level 6MB cap is verified
    // live on the dev/prod stack (curl multipart), not in MockMvc.

    private static byte[] pngBytesOfSize(int size) {
        byte[] body = new byte[size];
        System.arraycopy(new byte[]{(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A},
                0, body, 0, 8);
        return body;
    }

    @Test
    @Order(11)
    void uploadPictureStoresKeyAndReturnsUrl() throws Exception {
        when(objectStorage.generateDownloadUrl(anyString()))
                .thenAnswer(inv -> "http://storage.test/helloauth/" + inv.getArgument(0, String.class));

        mockMvc.perform(multipart("/api/v1/account/profile")
                        .file(new MockMultipartFile("file", "pic.png", "image/png", pngBytesOfSize(1024)))
                        .with(userJwt(testUserId.toString())))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.pictureUrl")
                        .value(org.hamcrest.Matchers.containsString("/avatars/" + testUserId + "/")));

        String picture = userRepository.findByUsername(TEST_USERNAME)
                .orElseThrow().getPicture();
        assertThat(picture).startsWith("avatars/" + testUserId + "/").endsWith(".png");
    }

    @Test
    @Order(12)
    void uploadPictureOverDomainCapIsRejected() throws Exception {
        mockMvc.perform(multipart("/api/v1/account/profile")
                        .file(new MockMultipartFile("file", "big.png", "image/png",
                                pngBytesOfSize(5 * 1024 * 1024 + 1024)))
                        .with(userJwt(testUserId.toString())))
                .andExpect(status().isPayloadTooLarge());
    }

    @Test
    @Order(13)
    void uploadPictureNonImageIsRejected() throws Exception {
        mockMvc.perform(multipart("/api/v1/account/profile")
                        .file(new MockMultipartFile("file", "notes.txt", "text/plain",
                                "definitely not an image".getBytes()))
                        .with(userJwt(testUserId.toString())))
                .andExpect(status().isBadRequest());
    }

    @Test
    @Order(14)
    void cleanup() {
        userRepository.findByUsername(TEST_USERNAME)
                .ifPresent(u -> userRepository.delete(u));
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization_consent WHERE principal_name = ?", TEST_USERNAME);
    }
}
