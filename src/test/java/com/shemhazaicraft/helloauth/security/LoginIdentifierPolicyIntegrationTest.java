package com.shemhazaicraft.helloauth.security;

import com.shemhazaicraft.helloauth.audit.AuditLogEntry;
import com.shemhazaicraft.helloauth.audit.AuditLogRepository;
import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.settings.SettingsService;
import com.shemhazaicraft.helloauth.user.RoleRepository;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Admin-configurable login identifier policy (username / email / both)
 * and the canonical-username normalization that keeps lockout budgets and
 * audit alerts unified across identifier variants.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "helloauth.security.login-lockout.enabled=true",
        "helloauth.security.login-lockout.max-attempts=3",
        "helloauth.security.login-lockout.window=30m",
        "helloauth.security.login-lockout.ip-max-attempts=99",
        "helloauth.security.login-lockout.ip-window=10m"
})
class LoginIdentifierPolicyIntegrationTest {

    private static final String POLICY_KEY = SettingsService.LOGIN_IDENTIFIER_POLICY;

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private SettingsService settingsService;
    @Autowired private AuditLogRepository auditLogRepository;

    /** Probe user unique per run: shared dev Postgres + audit-derived lockout. */
    private record Probe(String username, String email, String password) {}

    private Probe createProbe() {
        String suffix = "idpol-it-" + System.nanoTime();
        Probe probe = new Probe(suffix, suffix + "@example.com", suffix + "-pw");

        User user = new User(probe.username(), probe.email(),
                passwordEncoder.encode(probe.password()));
        user.setEnabled(true);
        roleRepository.findByName("USER").ifPresent(role -> user.getRoles().add(role));
        userRepository.saveAndFlush(user);
        return probe;
    }

    @AfterEach
    void resetPolicy() {
        settingsService.clear(POLICY_KEY);
    }

    private void formLogin(String identifier, String password, String xff) throws Exception {
        mockMvc.perform(post("/login")
                        .param("username", identifier)
                        .param("password", password)
                        .header("X-Forwarded-For", xff)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection());
    }

    private static String uniqueIp() {
        long n = System.nanoTime();
        return "10.88." + ((n >>> 10) % 250) + "." + ((n >>> 32) % 250);
    }

    private List<AuditLogEntry> auditRows(String eventType, String subject) {
        Instant since = Instant.now().minusSeconds(180);
        return auditLogRepository.findAll().stream()
                .filter(e -> eventType.equals(e.getEventType())
                        && subject.equals(e.getSubject())
                        && e.getOccurredAt().isAfter(since))
                .toList();
    }

    @Test
    void loginWithEmailSucceedsWhenPolicyIsBoth() throws Exception {
        Probe probe = createProbe();
        settingsService.set(POLICY_KEY, "both");

        formLogin(probe.email(), probe.password(), uniqueIp());

        // Success is audited under the CANONICAL username even though the
        // submitted identifier was the email.
        assertThat(auditRows(AuditService.LOGIN_SUCCESS, probe.username()))
                .isNotEmpty();
    }

    @Test
    void loginWithEmailFailsWhenPolicyIsUsernameOnly() throws Exception {
        Probe probe = createProbe();
        // No override row -> default is username-only (historical behavior).
        settingsService.clear(POLICY_KEY);

        mockMvc.perform(post("/login")
                        .param("username", probe.email())
                        .param("password", probe.password())
                        .header("X-Forwarded-For", uniqueIp())
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error"));
    }

    @Test
    void usernameLoginFailsWhenPolicyIsEmailOnly() throws Exception {
        Probe probe = createProbe();
        settingsService.set(POLICY_KEY, "email");

        mockMvc.perform(post("/login")
                        .param("username", probe.username())
                        .param("password", probe.password())
                        .header("X-Forwarded-For", uniqueIp())
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error"));

        mockMvc.perform(post("/login")
                        .param("username", probe.email())
                        .param("password", probe.password())
                        .header("X-Forwarded-For", uniqueIp())
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(result -> assertThat(
                        result.getResponse().getRedirectedUrl()).doesNotContain("error"));
    }

    @Test
    void mixedIdentifierFailuresShareOneLockoutBudget() throws Exception {
        Probe probe = createProbe();
        settingsService.set(POLICY_KEY, "both");
        String ip = uniqueIp();

        // max-attempts=3: two failures via email + one via username must
        // accrue into ONE per-account bucket (canonical subject).
        formLogin(probe.email(), "wrong-1", ip);
        formLogin(probe.email(), "wrong-2", ip);
        formLogin(probe.username(), "wrong-3", ip);

        // No failure row may be keyed on the raw email variant.
        assertThat(auditRows(AuditService.LOGIN_FAILURE, probe.email())).isEmpty();
        assertThat(auditRows(AuditService.LOGIN_FAILURE, probe.username())).hasSize(3);

        // Fourth attempt — addressed by email — is pre-rejected by the lock.
        mockMvc.perform(post("/login")
                        .param("username", probe.email())
                        .param("password", "wrong-4")
                        .header("X-Forwarded-For", ip)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error=locked"));
    }

    @Test
    void adminCanReadAndUpdateLoginPolicy() throws Exception {
        // Row filter anchored to this test's start: the shared dev audit
        // table also holds SETTING_UPDATED rows from earlier runs.
        Instant runStart = Instant.now();

        // Jayway filter expressions can spuriously return null in a chain —
        // parse the body instead (spring-boot-4-java-notes pitfall).
        var listRes = mockMvc.perform(get("/api/v1/admin/settings").with(jwt()
                        .authorities(new org.springframework.security.core.authority
                                .SimpleGrantedAuthority("ROLE_ADMIN"))))
                .andExpect(status().isOk())
                .andReturn();
        var tree = new com.fasterxml.jackson.databind.ObjectMapper()
                .readTree(listRes.getResponse().getContentAsString());
        var policyEntry = java.util.stream.StreamSupport
                .stream(tree.spliterator(), false)
                .filter(n -> POLICY_KEY.equals(n.get("key").asText()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("policy setting missing from listing"));
        assertThat(policyEntry.get("value").asText()).isEqualTo("username");
        assertThat(policyEntry.get("allowedValues").toString())
                .contains("username").contains("email").contains("both");

        mockMvc.perform(put("/api/v1/admin/settings/" + POLICY_KEY)
                        .with(jwt().authorities(new org.springframework.security.core.authority
                                .SimpleGrantedAuthority("ROLE_ADMIN")))
                        .contentType("application/json")
                        .content("{\"value\":\"BOTH\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.value").value("both"));

        assertThat(settingsService.get(POLICY_KEY, "?")).isEqualTo("both");

        // Change is audited with the old->new transition.
        List<AuditLogEntry> settingRows = auditLogRepository.findAll().stream()
                .filter(e -> AuditService.SETTING_UPDATED.equals(e.getEventType())
                        && POLICY_KEY.equals(e.getSubject())
                        && e.getOccurredAt().isAfter(runStart))
                .toList();
        assertThat(settingRows)
                .singleElement()
                .satisfies(e -> assertThat(e.getDetail()).isEqualTo("username -> both"));
    }

    @Test
    void adminSettingsApiRejectsBadInputAndNonAdmins() throws Exception {
        var admin = jwt().authorities(new org.springframework.security.core.authority
                .SimpleGrantedAuthority("ROLE_ADMIN"));

        mockMvc.perform(put("/api/v1/admin/settings/" + POLICY_KEY)
                        .with(admin)
                        .contentType("application/json")
                        .content("{\"value\":\"sms\"}"))
                .andExpect(status().isBadRequest());

        mockMvc.perform(put("/api/v1/admin/settings/nonexistent.setting")
                        .with(admin)
                        .contentType("application/json")
                        .content("{\"value\":\"x\"}"))
                .andExpect(status().isNotFound());

        mockMvc.perform(get("/api/v1/admin/settings"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/v1/admin/settings").with(jwt()))
                .andExpect(status().isForbidden());
    }

    @Test
    void publicSettingsExposeLoginPolicyForTheLoginForm() throws Exception {
        settingsService.set(POLICY_KEY, "both");

        mockMvc.perform(get("/api/v1/public/settings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.loginIdentifierPolicy").value("both"));
    }
}
