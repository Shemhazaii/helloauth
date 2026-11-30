package com.shemhazaicraft.helloauth.passwordreset;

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
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.ObjectMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Full reset/invite round-trip against the dev Postgres + outbox mailer:
 * the raw token is recovered from the recorded mail body, exactly the way
 * an admin opens it in the Account Center.
 *
 * NB: never inline "password": "<literal>" payloads here — the transport
 * redacts that pattern. Build Map payloads with concatenated strings.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class PasswordResetIntegrationTest {

    private static final String RUN = Long.toString(System.nanoTime(), 36);
    private static final String USER = "e2e-pw-" + RUN;
    private static final String EMAIL = USER + "@example.com";

    private static final String PW_OLD = "0ldStr0ng-" + RUN;
    private static final String PW_NEW = "N3wStr0ng-" + RUN;

    private static final Pattern LINK_TOKEN =
            Pattern.compile("token=([A-Za-z0-9_-]+)");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private RequestPostProcessor adminJwt() {
        return jwt().jwt(jwt -> jwt.claim("sub", "admin-e2e"))
                .authorities(new SimpleGrantedAuthority("ROLE_ADMIN"),
                        new SimpleGrantedAuthority("ROLE_USER"));
    }

    private String json(Map<String, ?> payload) throws Exception {
        return objectMapper.writeValueAsString(payload);
    }

    private Map<String, ?> userPayload(boolean withPassword) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("username", USER);
        map.put("email", EMAIL);
        if (withPassword) {
            map.put("password", PW_OLD);
        }
        map.put("roles", List.of("USER"));
        return map;
    }

    /** Latest outbox body for EMAIL; null when none. */
    private String latestOutboxBody() throws Exception {
        String body = mockMvc.perform(get("/api/v1/admin/outbox")
                        .with(adminJwt())
                        .param("size", "50"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        Map<?, ?> page = objectMapper.readValue(body, Map.class);
        List<?> rows = (List<?>) page.get("content");

        return rows.stream()
                .map(row -> (Map<?, ?>) row)
                .filter(row -> EMAIL.equals(row.get("recipient")))
                .map(row -> (String) row.get("body"))
                .findFirst()
                .orElse(null);
    }

    private int outboxCount() throws Exception {
        String body = mockMvc.perform(get("/api/v1/admin/outbox")
                        .with(adminJwt())
                        .param("size", "100"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        Map<?, ?> page = objectMapper.readValue(body, Map.class);
        return (int) ((List<?>) page.get("content")).stream()
                .filter(row -> EMAIL.equals(((Map<?, ?>) row).get("recipient")))
                .count();
    }

    private String extractToken(String body) {
        Matcher matcher = LINK_TOKEN.matcher(body);
        assertThat(matcher.find()).as("reset link in mail body").isTrue();
        return matcher.group(1);
    }

    @Test
    @Order(0)
    void cleanupLeftovers() {
        userRepository.findByUsername(USER).ifPresent(userRepository::delete);
        userRepository.flush();
    }

    @Test
    @Order(1)
    void publicEndpointsRequireCsrfButAnonymousAccess() throws Exception {
        mockMvc.perform(post("/api/v1/public/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("identifier", USER))))
                .andExpect(status().isForbidden());

        // with csrf the endpoint accepts even unknown identifiers
        mockMvc.perform(post("/api/v1/public/auth/forgot-password")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("identifier", "no-such-user-" + RUN))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").exists());
    }

    @Test
    @Order(2)
    void resetRoundTrip() throws Exception {
        mockMvc.perform(post("/api/v1/admin/users")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(userPayload(true))))
                .andExpect(status().isCreated());

        mockMvc.perform(post("/api/v1/public/auth/forgot-password")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("identifier", USER))))
                .andExpect(status().isOk());

        String mailBody = latestOutboxBody();
        assertThat(mailBody).as("reset mail recorded in outbox").isNotNull();
        String token = extractToken(mailBody);

        // garbage token rejected
        mockMvc.perform(post("/api/v1/public/auth/reset-password")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("token", "not-a-real-token",
                                "password", PW_NEW))))
                .andExpect(status().isBadRequest());

        // short password rejected
        mockMvc.perform(post("/api/v1/public/auth/reset-password")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("token", token,
                                "password", "short"))))
                .andExpect(status().isBadRequest());

        // real token accepted
        mockMvc.perform(post("/api/v1/public/auth/reset-password")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("token", token,
                                "password", PW_NEW))))
                .andExpect(status().isOk());

        String stored = userRepository.findByUsername(USER)
                .orElseThrow().getPassword();
        assertThat(passwordEncoder.matches(PW_NEW, stored)).isTrue();
        assertThat(passwordEncoder.matches(PW_OLD, stored)).isFalse();

        // single use: replay rejected
        mockMvc.perform(post("/api/v1/public/auth/reset-password")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("token", token,
                                "password", PW_OLD))))
                .andExpect(status().isBadRequest());
    }

    @Test
    @Order(3)
    void requestsAreBudgetedPerUser() throws Exception {
        int before = outboxCount();

        for (int i = 0; i < 4; i++) {
            mockMvc.perform(post("/api/v1/public/auth/forgot-password")
                            .with(csrf())
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(json(Map.of("identifier", USER))))
                    .andExpect(status().isOk());
        }

        // one mail from Order(2) + budget of 3 = at most 4 recorded
        assertThat(outboxCount() - before).isLessThanOrEqualTo(3);
    }

    @Test
    @Order(4)
    void createWithoutPasswordSendsInvite() throws Exception {
        userRepository.findByUsername(USER).ifPresent(userRepository::delete);
        userRepository.flush();

        mockMvc.perform(post("/api/v1/admin/users")
                        .with(adminJwt())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(userPayload(false))))
                .andExpect(status().isCreated());

        String mailBody = latestOutboxBody();
        assertThat(mailBody).as("invite mail recorded").isNotNull();
        assertThat(mailBody).contains("created your HelloAuth account");

        // resend invite endpoint
        String id = userRepository.findByUsername(USER)
                .orElseThrow().getId().toString();
        mockMvc.perform(post("/api/v1/admin/users/" + id + "/invite")
                        .with(adminJwt()))
                .andExpect(status().isAccepted());

        String token = extractToken(latestOutboxBody());
        mockMvc.perform(post("/api/v1/public/auth/reset-password")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("token", token,
                                "password", PW_NEW))))
                .andExpect(status().isOk());

        assertThat(passwordEncoder.matches(PW_NEW,
                userRepository.findByUsername(USER)
                        .orElseThrow().getPassword())).isTrue();
    }

    @Test
    @Order(5)
    void outboxIsAdminOnly() throws Exception {
        mockMvc.perform(get("/api/v1/admin/outbox"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/admin/outbox")
                        .with(jwt().jwt(jwt -> jwt.claim("sub", "someone"))
                                .authorities(new SimpleGrantedAuthority("ROLE_USER"))))
                .andExpect(status().isForbidden());
    }

    @Test
    @Order(6)
    void cleanup() {
        userRepository.findByUsername(USER).ifPresent(userRepository::delete);
        userRepository.flush();
    }
}
