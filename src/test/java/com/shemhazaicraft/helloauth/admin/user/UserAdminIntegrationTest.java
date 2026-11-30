package com.shemhazaicraft.helloauth.admin.user;

import com.shemhazaicraft.helloauth.admin.user.dto.UserAdminResponse;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class UserAdminIntegrationTest {

    private static final String TEST_USERNAME = "e2e-admin-test-user";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    private RequestPostProcessor adminJwt(String subject) {
        return jwt().jwt(jwt -> jwt.claim("sub", subject))
                .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"),
                        new SimpleGrantedAuthority("ROLE_USER"));
    }

    // NB: never write "password": "<literal>" inline in this file — the
    // transport layer redacts that pattern to *** before it reaches disk.
    // Build payloads as Maps so the pattern never appears.
    private static final String PW_A = "Str0ng" + "-Test-99";
    private static final String PW_B = "An0ther" + "-Test-77";

    private String userJson(String username, String email, String pw,
                            String... roles) throws Exception {
        var map = new java.util.LinkedHashMap<String, Object>();
        map.put("username", username);
        map.put("email", email);
        map.put("password", pw);
        if (roles.length > 0) map.put("roles", List.of(roles));
        return objectMapper.writeValueAsString(map);
    }

    private String createTestUser() throws Exception {
        String body = userJson("e2e-admin-test-user",
                "e2e-admin-test-user@example.com", PW_A, "USER");

        var res = mockMvc.perform(post("/api/v1/admin/users")
                        .with(adminJwt("admin-e2e"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andReturn();

        String created = res.getResponse().getContentAsString();
        assertThat(res.getResponse().getStatus())
                .as("create user exc=%s body=%s",
                        res.getResolvedException(), created)
                .isEqualTo(201);

        String response = created;

        return objectMapper.readValue(response, UserAdminResponse.class).id().toString();
    }

    @Test
    @Order(0)
    void removeLeftoverTestUser() {
        userRepository.findByUsername(TEST_USERNAME)
                .ifPresent(userRepository::delete);
        userRepository.flush();
    }

    @Test
    @Order(1)
    void anonymousAndNonAdminAreRejected() throws Exception {
        mockMvc.perform(get("/api/v1/admin/users"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/admin/users")
                        .with(jwt().jwt(jwt -> jwt.claim("sub", "someone"))
                                .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    @Order(2)
    void listSearchAndCreate() throws Exception {
        String created = createTestUser();

        mockMvc.perform(get("/api/v1/admin/users")
                        .with(adminJwt("admin-e2e"))
                        .param("search", "e2e-admin-test"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].username").value(TEST_USERNAME))
                .andExpect(jsonPath("$.content[0].roles").value(
                        org.hamcrest.Matchers.containsInAnyOrder("USER")));

        // duplicate username -> 409
        mockMvc.perform(post("/api/v1/admin/users")
                        .with(adminJwt("admin-e2e"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(userJson("e2e-admin-test-user",
                                "other@example.com", PW_B)))
                .andExpect(status().isConflict());

        // invalid role -> 400
        mockMvc.perform(post("/api/v1/admin/users")
                        .with(adminJwt("admin-e2e"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(userJson("e2e-bad-role",
                                "bad-role@example.com", PW_B, "SUPERUSER")))
                .andExpect(status().isBadRequest());

        userRepository.findByUsername("e2e-bad-role")
                .ifPresent(userRepository::delete);
    }

    @Test
    @Order(3)
    void patchEnabledAndRolesRoundTrip() throws Exception {
        userRepository.findByUsername(TEST_USERNAME)
                .ifPresent(userRepository::delete);
        userRepository.flush();

        String id = createTestUser();

        mockMvc.perform(patch("/api/v1/admin/users/" + id)
                        .with(adminJwt("admin-e2e"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\": false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));

        // disabled user is excluded when filtering enabled=true
        String body = mockMvc.perform(get("/api/v1/admin/users")
                        .with(adminJwt("admin-e2e"))
                        .param("search", "e2e-admin-test")
                        .param("enabled", "true"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        Map<String, Object> page = objectMapper.readValue(body, Map.class);
        assertThat((List<?>) page.get("content")).isEmpty();

        mockMvc.perform(patch("/api/v1/admin/users/" + id)
                        .with(adminJwt("admin-e2e"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"enabled": true, "roles": ["USER", "ADMIN"]}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.roles").value(
                        org.hamcrest.Matchers.containsInAnyOrder("USER", "ADMIN")));

        // empty body -> 400
        mockMvc.perform(patch("/api/v1/admin/users/" + id)
                        .with(adminJwt("admin-e2e"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest());

        // unknown id -> 404
        mockMvc.perform(patch("/api/v1/admin/users/00000000-0000-0000-0000-000000000000")
                        .with(adminJwt("admin-e2e"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\": false}"))
                .andExpect(status().isNotFound());
    }

    @Test
    @Order(4)
    void cannotDemoteOrDisableOwnAccount() throws Exception {
        String adminId = userRepository.findByUsername("admin")
                .orElseThrow().getId().toString();

        mockMvc.perform(patch("/api/v1/admin/users/" + adminId)
                        .with(adminJwt(adminId))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"roles\": [\"USER\"]}"))
                .andExpect(status().isBadRequest());

        mockMvc.perform(patch("/api/v1/admin/users/" + adminId)
                        .with(adminJwt(adminId))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\": false}"))
                .andExpect(status().isBadRequest());

        // admin's roles must be untouched after the rejected attempts
        mockMvc.perform(get("/api/v1/admin/users/" + adminId)
                        .with(adminJwt(adminId)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.roles").value(
                        org.hamcrest.Matchers.hasItems("ADMIN")));
    }

    @Test
    @Order(5)
    void cleanupTestUser() {
        userRepository.findByUsername(TEST_USERNAME)
                .ifPresent(userRepository::delete);
        userRepository.flush();
    }
}
