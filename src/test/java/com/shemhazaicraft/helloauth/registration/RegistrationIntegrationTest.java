package com.shemhazaicraft.helloauth.registration;

import com.shemhazaicraft.helloauth.user.UserRepository;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import tools.jackson.databind.ObjectMapper;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Public sign-up + email-verification round-trip against dev Postgres and
 * the outbox mailer. Mirrors PasswordResetIntegrationTest conventions:
 * unique username suffix AND unique X-Forwarded-For per run (lockout and
 * sign-up budgets count shared-DB rows), and the raw VERIFY token is read
 * back from the recorded mail body.
 *
 * NB: never inline "password": "<literal>" payloads here — the transport
 * redacts that pattern. Build Map payloads with concatenated strings.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class RegistrationIntegrationTest {

    private static final String RUN = Long.toString(System.nanoTime(), 36);
    private static final String USER = "e2e-reg-" + RUN;
    private static final String EMAIL = USER + "@example.com";

    private static final String PW = "R3gStr0ng-" + RUN;

    // Deterministic per-run fake client IP so shared-DB budgets never collide.
    private static final String IP = String.format(
            "10.77.%d.%d",
            Math.floorMod(RUN.hashCode(), 254) + 1,
            Math.floorMod(RUN.hashCode() * 31, 254) + 1);

    private static final Pattern LINK_TOKEN =
            Pattern.compile("token=([A-Za-z0-9_-]+)");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    private RequestPostProcessor adminJwt() {
        return jwt().jwt(jwt -> jwt.claim("sub", "admin-e2e"))
                .authorities(new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_ADMIN"),
                        new org.springframework.security.core.authority.SimpleGrantedAuthority("ROLE_USER"));
    }

    private String json(Map<String, ?> payload) throws Exception {
        return objectMapper.writeValueAsString(payload);
    }

    private Map<String, Object> registerPayload(String username, String email) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("username", username);
        map.put("email", email);
        map.put("password", PW);
        return map;
    }

    private String latestVerifyMailBody() throws Exception {
        String body = mockMvc.perform(get("/api/v1/admin/outbox")
                        .with(adminJwt())
                        .param("size", "50"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        Map<?, ?> page = objectMapper.readValue(body, Map.class);

        return ((java.util.List<?>) page.get("content")).stream()
                .map(row -> (Map<?, ?>) row)
                .filter(row -> EMAIL.equals(row.get("recipient")))
                .map(row -> (String) row.get("body"))
                .findFirst()
                .orElse(null);
    }

    private String latestVerifyMailSubject() throws Exception {
        String body = mockMvc.perform(get("/api/v1/admin/outbox")
                        .with(adminJwt())
                        .param("size", "50"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        Map<?, ?> page = objectMapper.readValue(body, Map.class);

        return ((java.util.List<?>) page.get("content")).stream()
                .map(row -> (Map<?, ?>) row)
                .filter(row -> EMAIL.equals(row.get("recipient")))
                .map(row -> (String) row.get("subject"))
                .findFirst()
                .orElse(null);
    }

    private String extractToken(String body) {
        Matcher matcher = LINK_TOKEN.matcher(body);
        assertThat(matcher.find()).as("verify link in mail body").isTrue();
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
    void registerRequiresCsrfAndValidatesInput() throws Exception {
        mockMvc.perform(post("/api/v1/public/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(registerPayload(USER, EMAIL))))
                .andExpect(status().isForbidden());

        // username pattern enforced
        mockMvc.perform(post("/api/v1/public/auth/register")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(registerPayload("a", EMAIL))))
                .andExpect(status().isBadRequest());

        // password min length enforced (jakarta @Size)
        Map<String, Object> shortPw = registerPayload(USER, EMAIL);
        shortPw.put("password", "short");
        mockMvc.perform(post("/api/v1/public/auth/register")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(shortPw)))
                .andExpect(status().isBadRequest());
    }

    @Test
    @Order(2)
    void registerCreatesDisabledUserAndEmailsVerifyLink() throws Exception {
        mockMvc.perform(post("/api/v1/public/auth/register")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(registerPayload(USER, EMAIL))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").exists());

        assertThat(userRepository.findByUsername(USER))
                .get()
                .satisfies(user -> {
                    assertThat(user.isEnabled()).isFalse();
                    assertThat(user.getRoles())
                            .extracting(role -> role.getName())
                            .containsExactly("USER");
                });

        String mailBody = latestVerifyMailBody();
        assertThat(mailBody).as("verification mail recorded").isNotNull();
        assertThat(latestVerifyMailSubject())
                .isEqualTo("Confirm your HelloAuth account");
        assertThat(mailBody).contains("activate your")
                .contains("/verify-email?token=");
    }

    @Test
    @Order(3)
    void unverifiedUserCannotLogIn() throws Exception {
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .param("username", USER)
                        .param("password", PW))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error=unverified"));
    }

    @Test
    @Order(4)
    void verifyTokenIsNotASetPasswordLink() throws Exception {
        String token = extractToken(latestVerifyMailBody());

        mockMvc.perform(post("/api/v1/public/auth/reset-password")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("token", token, "password", PW + "-x"))))
                .andExpect(status().isBadRequest());
    }

    @Test
    @Order(5)
    void verifyLinkActivatesAccountAndIsSingleUse() throws Exception {
        String token = extractToken(latestVerifyMailBody());

        // garbage token rejected
        mockMvc.perform(post("/api/v1/public/auth/verify-email")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("token", "not-a-real-token"))))
                .andExpect(status().isBadRequest());

        mockMvc.perform(post("/api/v1/public/auth/verify-email")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("token", token))))
                .andExpect(status().isOk());

        assertThat(userRepository.findByUsername(USER).orElseThrow().isEnabled())
                .isTrue();

        // replay rejected
        mockMvc.perform(post("/api/v1/public/auth/verify-email")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(Map.of("token", token))))
                .andExpect(status().isBadRequest());
    }

    @Test
    @Order(6)
    void verifiedUserCanLogIn() throws Exception {
        var result = mockMvc.perform(post("/login")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .param("username", USER)
                        .param("password", PW))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        assertThat(result.getResponse().getRedirectedUrl())
                .doesNotContain("error=");
    }

    @Test
    @Order(7)
    void duplicateUsernameAndEmailConflict() throws Exception {
        mockMvc.perform(post("/api/v1/public/auth/register")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(registerPayload(
                                USER, "fresh-" + RUN + "@example.com"))))
                .andExpect(status().isConflict());

        mockMvc.perform(post("/api/v1/public/auth/register")
                        .with(csrf())
                        .header("X-Forwarded-For", IP)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(registerPayload(
                                "fresh-" + RUN, EMAIL))))
                .andExpect(status().isConflict());
    }

    @Test
    @Order(8)
    void cleanup() {
        userRepository.findByUsername(USER).ifPresent(userRepository::delete);
        userRepository.flush();
    }
}
