package com.shemhazaicraft.helloauth.mfa;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.shemhazaicraft.helloauth.configs.MfaProperties;
import com.shemhazaicraft.helloauth.user.Role;
import com.shemhazaicraft.helloauth.user.RoleRepository;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// SessionAutoConfiguration excluded: this class shares state via a literal
// MockHttpSession passed through .session(...), which only works with
// container-native sessions. Session STORAGE is guarded by
// WebSessionPolicyTest + SessionPersistenceIntegrationTest, not here.
@SpringBootTest(properties = {
        "spring.autoconfigure.exclude="
        + "org.springframework.boot.session.autoconfigure.SessionAutoConfiguration,"
        + "org.springframework.boot.session.jdbc.autoconfigure.JdbcSessionAutoConfiguration"})
@AutoConfigureMockMvc
// Pinned, not dev-yaml-derived: the redirect target after a no-saved-request
// MFA pass is whatever web-home-url is (dev currently points at :3001), and
// the role gate under test only exists when enforce-role is set (dev leaves
// it blank). Pinning keeps the assertions meaningful regardless of dev drift.
@TestPropertySource(properties = {
        "helloauth.web-home-url=/",
        "helloauth.security.mfa.enforce-role=ADMIN"
})
class MfaIntegrationTest {

    private static final String RUN_TAG = "e2e-mfa-" + (System.nanoTime() % 1000000);
    private static final String RAW_PASSWORD = "Test-Pass-123";

    @Autowired private MockMvc mockMvc;
    private final ObjectMapper objectMapper = new ObjectMapper();
    @Autowired private MfaService mfaService;
    @Autowired private MfaProperties mfaProperties;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private org.springframework.security.crypto.password.PasswordEncoder passwordEncoder;
    @Autowired private org.springframework.jdbc.core.JdbcTemplate jdbcTemplate;

    private User admin;
    private User plain;
    private final List<String> createdUsernames = new ArrayList<>();

    private RequestPostProcessor userJwt(User user) {
        return jwt().jwt(jwt -> jwt.claim("sub", user.getId().toString()));
    }

    @BeforeEach
    void seedUsers() {
        admin = ensureUser(RUN_TAG + "-admin", true);
        plain = ensureUser(RUN_TAG + "-user", false);
    }

    @AfterEach
    void cleanup() {
        createdUsernames.forEach(name ->
                userRepository.findByUsername(name)
                        .ifPresent(userRepository::delete));
        jdbcTemplate.update(
                "delete from audit_log where subject like ?", RUN_TAG + "%");
    }

    @Test
    void enrolledSecretIsStoredEncryptedAtRest() throws Exception {
        MvcResult enroll = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll").with(userJwt(admin)))
                .andExpect(status().isOk())
                .andReturn();
        String handedToClient = objectMapper.readTree(
                enroll.getResponse().getContentAsString()).get("secret").asText();
        mockMvc.perform(post("/api/v1/account/mfa/enroll/confirm").with(userJwt(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + mfaService.currentCode(handedToClient) + "\"}"))
                .andExpect(status().isOk());

        String stored = jdbcTemplate.queryForObject(
                "select secret from mfa_secrets where user_id = ? and confirmed = true",
                String.class, admin.getId());
        assertThat(stored).startsWith("enc:v1:").isNotEqualTo(handedToClient);
        assertThat(stored).doesNotContain(handedToClient);
    }

    @Test
    void rememberDeviceRegistersServerSideTrustAndRevocationWorks() throws Exception {
        MvcResult enroll = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll").with(userJwt(admin)))
                .andExpect(status().isOk()).andReturn();
        String secret = objectMapper.readTree(
                enroll.getResponse().getContentAsString()).get("secret").asText();
        mockMvc.perform(post("/api/v1/account/mfa/enroll/confirm").with(userJwt(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + mfaService.currentCode(secret) + "\"}"))
                .andExpect(status().isOk());

        // Login with "remember this device"
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(post("/login").session(session).with(csrf())
                        .param("username", admin.getUsername())
                        .param("password", "Test-Pass-123"))
                .andExpect(redirectedUrl("http://localhost:3000/mfa"));
        mockMvc.perform(post("/mfa").session(session).with(csrf())
                        .param("code", mfaService.currentCode(secret))
                        .param("remember", "on"))
                .andExpect(redirectedUrl("/"));

        Integer active = jdbcTemplate.queryForObject(
                "select count(*) from trusted_devices where user_id = ? and revoked_at is null",
                Integer.class, admin.getId());
        assertThat(active).isEqualTo(1);

        // List via the account API, then revoke it
        MvcResult list = mockMvc.perform(
                        get("/api/v1/account/mfa/devices").with(userJwt(admin)))
                .andExpect(status().isOk()).andReturn();
        JsonNode devices = objectMapper.readTree(list.getResponse().getContentAsString());
        assertThat(devices.size()).isEqualTo(1);
        String deviceId = devices.get(0).get("id").asText();
        mockMvc.perform(delete("/api/v1/account/mfa/devices/" + deviceId).with(userJwt(admin)))
                .andExpect(status().isNoContent());

        Integer revoked = jdbcTemplate.queryForObject(
                "select count(*) from trusted_devices where user_id = ? and revoked_at is not null",
                Integer.class, admin.getId());
        assertThat(revoked).isEqualTo(1);
        mockMvc.perform(get("/api/v1/account/mfa/devices").with(userJwt(admin)))
                .andExpect(jsonPath("$").isArray())
                .andExpect(jsonPath("$.length()").value(0));
    }

    @Test
    void secondEnrollmentAddsDeviceWithoutInvalidatingFirst() throws Exception {
        // Device 1: enroll + confirm
        MvcResult enroll1 = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll").with(userJwt(admin)))
                .andExpect(status().isOk()).andReturn();
        String secret1 = objectMapper.readTree(
                enroll1.getResponse().getContentAsString()).get("secret").asText();
        mockMvc.perform(post("/api/v1/account/mfa/enroll/confirm").with(userJwt(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + mfaService.currentCode(secret1) + "\"}"))
                .andExpect(status().isOk());

        // Device 2: enroll again while already enabled — must not 409
        MvcResult enroll2 = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll").with(userJwt(admin)))
                .andExpect(status().isOk()).andReturn();
        String secret2 = objectMapper.readTree(
                enroll2.getResponse().getContentAsString()).get("secret").asText();
        assertThat(secret2).isNotEqualTo(secret1);
        mockMvc.perform(post("/api/v1/account/mfa/enroll/confirm").with(userJwt(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + mfaService.currentCode(secret2) + "\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/account/mfa/status").with(userJwt(admin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.deviceCount").value(2));

        // Device 1's code still passes the login challenge
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(post("/login").session(session).with(csrf())
                        .param("username", admin.getUsername())
                        .param("password", "Test-Pass-123"))
                .andExpect(redirectedUrl("http://localhost:3000/mfa"));
        mockMvc.perform(post("/mfa").session(session).with(csrf())
                        .param("code", mfaService.currentCode(secret1)))
                .andExpect(redirectedUrl("/"));

        // Disable with device 2's code wipes all devices
        mockMvc.perform(post("/api/v1/account/mfa/disable").with(userJwt(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + mfaService.currentCode(secret2) + "\"}"))
                .andExpect(status().isNoContent());
        Integer rows = jdbcTemplate.queryForObject(
                "select count(*) from mfa_secrets where user_id = ?", Integer.class, admin.getId());
        assertThat(rows).isZero();
        mockMvc.perform(get("/api/v1/account/mfa/status").with(userJwt(admin)))
                .andExpect(jsonPath("$.enabled").value(false))
                .andExpect(jsonPath("$.deviceCount").value(0));
    }

    @Test
    void qrPairingCodeRedeemsOnceAndCreatesDevice() throws Exception {
        MvcResult enroll = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll").with(userJwt(admin)))
                .andExpect(status().isOk()).andReturn();
        String secret = objectMapper.readTree(
                enroll.getResponse().getContentAsString()).get("secret").asText();
        mockMvc.perform(post("/api/v1/account/mfa/enroll/confirm").with(userJwt(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + mfaService.currentCode(secret) + "\"}"))
                .andExpect(status().isOk());

        MvcResult pairing = mockMvc.perform(
                        post("/api/v1/account/mfa/pairing-codes").with(userJwt(admin)))
                .andExpect(status().isOk()).andReturn();
        String code = objectMapper.readTree(
                pairing.getResponse().getContentAsString()).get("code").asText();
        assertThat(pairing.getResponse().getContentAsString())
                .contains("data:image/png;base64,");

        String deviceSecret = "qr-device-secret-" + System.nanoTime();
        mockMvc.perform(post("/api/v1/mfa/pairing/redeem")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code + "\",\"deviceSecret\":\"" + deviceSecret
                                + "\",\"deviceName\":\"QR Test Phone\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.deviceId").isNotEmpty());

        Integer devices = jdbcTemplate.queryForObject(
                "select count(*) from mfa_devices where user_id = ?", Integer.class, admin.getId());
        assertThat(devices).isEqualTo(1);

        // Single-use: the same code must not redeem again
        mockMvc.perform(post("/api/v1/mfa/pairing/redeem")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + code + "\",\"deviceSecret\":\"" + deviceSecret
                                + "\",\"deviceName\":\"QR Test Phone\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void pushApprovalCompletesLoginWithoutTotpCode() throws Exception {
        MvcResult enroll = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll").with(userJwt(admin)))
                .andExpect(status().isOk()).andReturn();
        String secret = objectMapper.readTree(
                enroll.getResponse().getContentAsString()).get("secret").asText();
        mockMvc.perform(post("/api/v1/account/mfa/enroll/confirm").with(userJwt(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"" + mfaService.currentCode(secret) + "\"}"))
                .andExpect(status().isOk());

        // Pair an authenticator device
        String deviceSecret = "test-device-secret-" + System.nanoTime();
        mockMvc.perform(post("/api/v1/mfa/devices").with(userJwt(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"deviceSecret\":\"" + deviceSecret
                                + "\",\"deviceName\":\"Test Phone\",\"pushToken\":\"dummy\"}"))
                .andExpect(status().isCreated());

        // Password step creates a pending push challenge for this session
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(post("/login").session(session).with(csrf())
                        .param("username", admin.getUsername())
                        .param("password", "Test-Pass-123"))
                .andExpect(redirectedUrl("http://localhost:3000/mfa"));
        String challengeId = jdbcTemplate.queryForObject(
                "select id from mfa_push_challenges where session_id = ?",
                String.class, session.getId());

        // Wrong device secret cannot approve
        mockMvc.perform(post("/api/v1/mfa/push-challenges/" + challengeId + "/approve")
                        .with(userJwt(admin)).header("X-Device-Secret", "wrong"))
                .andExpect(status().isUnauthorized());

        // App approves with the device secret
        mockMvc.perform(post("/api/v1/mfa/push-challenges/" + challengeId + "/approve")
                        .with(userJwt(admin)).header("X-Device-Secret", deviceSecret))
                .andExpect(status().isOk());

        // Browser redeems the approval: no TOTP code submitted
        mockMvc.perform(post("/mfa").session(session).with(csrf())
                        .param("pushChallengeId", challengeId))
                .andExpect(redirectedUrl("/"));
        assertThat(session.getAttribute(MfaAuthenticationFilter.PENDING_ATTR)).isNull();
        assertThat(session.getAttribute("SPRING_SECURITY_CONTEXT")).isNotNull();

        // Approval is single-use: replaying it must fail (pending marker
        // is gone, so the filter bounces to the login page).
        mockMvc.perform(post("/mfa").session(session).with(csrf())
                        .param("pushChallengeId", challengeId))
                .andExpect(redirectedUrl("/login?error"));
    }

    @Test
    void adminEnrollsAndCanLogInWithTotp() throws Exception {
        // Status before enrollment
        mockMvc.perform(get("/api/v1/account/mfa/status").with(userJwt(admin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false))
                .andExpect(jsonPath("$.canEnroll").value(true));

        // Start enrollment: secret + QR come back
        MvcResult enroll = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll").with(userJwt(admin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.secret").isNotEmpty())
                .andExpect(jsonPath("$.otpauthUri").exists())
                .andReturn();
        String secret = objectMapper.readTree(enroll.getResponse().getContentAsString())
                .get("secret").asText();
        assertThat(enroll.getResponse().getContentAsString())
                .doesNotContain("\"qrDataUri\":\"\"");

        // The QR pixels must decode to a scannable otpauth URI carrying the
        // real secret — not a library-nested otpauth://.../otpauth:// URI.
        JsonNode enrollJson = objectMapper.readTree(enroll.getResponse().getContentAsString());
        String qrDataUri = enrollJson.get("qrDataUri").asText();
        byte[] qrPng = java.util.Base64.getDecoder()
                .decode(qrDataUri.substring("data:image/png;base64,".length()));
        java.awt.image.BufferedImage qrImage =
                javax.imageio.ImageIO.read(new java.io.ByteArrayInputStream(qrPng));
        int qw = qrImage.getWidth(), qh = qrImage.getHeight();
        int[] qrgb = qrImage.getRGB(0, 0, qw, qh, null, 0, qw);
        String qrContent = new com.google.zxing.qrcode.QRCodeReader().decode(
                new com.google.zxing.BinaryBitmap(
                        new com.google.zxing.common.HybridBinarizer(
                                new com.google.zxing.RGBLuminanceSource(qw, qh, qrgb)))).getText();
        // QR text carries percent-encoded values; compare against decoded form
        // and base32 padding stripped from the response secret.
        String qrDecoded = java.net.URLDecoder.decode(qrContent, java.nio.charset.StandardCharsets.UTF_8);
        assertThat(qrDecoded).startsWith("otpauth://totp/");
        assertThat(qrDecoded).contains("secret=" + secret.replace("=", ""));
        assertThat(qrDecoded).contains("issuer=HelloAuth");
        // Old bug: builder was fed a prebuilt URI as the label, nesting it.
        assertThat(qrDecoded).doesNotContain("totp/otpauth");

        // Confirm with a wrong code: rejected
        mockMvc.perform(post("/api/v1/account/mfa/enroll/confirm")
                        .with(userJwt(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"code\":\"000000\"}"))
                .andExpect(status().isBadRequest());

        // Confirm with the live TOTP code: recovery codes returned once
        String code = mfaService.currentCode(secret);
        MvcResult confirm = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll/confirm")
                                .with(userJwt(admin))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"code\":\"" + code + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode codes = objectMapper.readTree(confirm.getResponse().getContentAsString())
                .get("codes");
        assertThat(codes.size()).isEqualTo(mfaProperties.recoveryCodeCount());

        mockMvc.perform(get("/api/v1/account/mfa/status").with(userJwt(admin)))
                .andExpect(jsonPath("$.enabled").value(true));

        // Step 1: password passes, session downgrades to pending challenge
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(post("/login")
                        .session(session)
                        .with(csrf())
                        .param("username", admin.getUsername())
                        .param("password", "Test-Pass-123"))
                .andExpect(redirectedUrl("http://localhost:3000/mfa"));
        assertThat(session.getAttribute(MfaAuthenticationFilter.PENDING_ATTR)).isNotNull();
        assertThat(session.getAttribute("SPRING_SECURITY_CONTEXT")).isNull();

        // Wrong code: bounced back, MFA_FAILURE audited
        mockMvc.perform(post("/mfa")
                        .session(session)
                        .with(csrf())
                        .param("code", "111111"))
                .andExpect(redirectedUrl("/mfa?error=invalid"));
        assertThat(countAudit("MFA_FAILURE", admin.getUsername())).isGreaterThanOrEqualTo(1);

        // Live code: authenticated, pending cleared
        mockMvc.perform(post("/mfa")
                        .session(session)
                        .with(csrf())
                        .param("code", mfaService.currentCode(secret))
                        .param("remember", "on"))
                .andExpect(redirectedUrl("/"));
        assertThat(session.getAttribute(MfaAuthenticationFilter.PENDING_ATTR)).isNull();
        assertThat(session.getAttribute("SPRING_SECURITY_CONTEXT")).isNotNull();

        // Regression guard: SS7 JwtGenerator derives authenticationTime from
        // FactorGrantedAuthority authorities on the session principal
        // (mirrors DaoAuthenticationProvider's FACTOR_PASSWORD on normal
        // login). Without a factor, POST /oauth2/token later 500s with
        // "authenticationTime cannot be null".
        Object securityContext = session.getAttribute("SPRING_SECURITY_CONTEXT");
        var auth = ((org.springframework.security.core.context.SecurityContext) securityContext)
                .getAuthentication();
        assertThat(auth.getAuthorities())
                .anyMatch(a -> a instanceof org.springframework.security.core.authority.FactorGrantedAuthority f
                        && f.getIssuedAt() != null);
    }

    @Test
    void trustedDeviceCookieSkipsChallenge() throws Exception {
        String secret = enrollAdmin();

        // First login: full challenge with remember=on, capture cookie
        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(post("/login")
                        .session(session).with(csrf())
                        .param("username", admin.getUsername())
                        .param("password", "Test-Pass-123"))
                .andExpect(redirectedUrl("http://localhost:3000/mfa"));

        MvcResult mfa = mockMvc.perform(post("/mfa")
                        .session(session).with(csrf())
                        .param("code", mfaService.currentCode(secret))
                        .param("remember", "on"))
                .andExpect(redirectedUrl("/"))
                .andReturn();

        String cookieValue = extractCookie(mfa);
        assertThat(cookieValue).isNotNull();

        // Second login from the same device: straight through
        MockHttpSession next = new MockHttpSession();
        mockMvc.perform(post("/login")
                        .session(next).with(csrf())
                        .cookie(new Cookie(mfaProperties.cookieName(), cookieValue))
                        .param("username", admin.getUsername())
                        .param("password", "Test-Pass-123"))
                .andExpect(redirectedUrl("/"));
        assertThat(next.getAttribute(MfaAuthenticationFilter.PENDING_ATTR)).isNull();
        assertThat(countAudit("MFA_SKIPPED_TRUSTED", admin.getUsername()))
                .isGreaterThanOrEqualTo(1);
    }

    @Test
    void recoveryCodeWorksOnceOnly() throws Exception {
        String secret = enrollAdmin();
        MvcResult confirm = lastConfirm;
        List<String> recovery = new ArrayList<>();
        objectMapper.readTree(confirm.getResponse().getContentAsString())
                .get("codes").forEach(n -> recovery.add(n.asText()));

        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(post("/login")
                        .session(session).with(csrf())
                        .param("username", admin.getUsername())
                        .param("password", "Test-Pass-123"))
                .andExpect(redirectedUrl("http://localhost:3000/mfa"));
        mockMvc.perform(post("/mfa")
                        .session(session).with(csrf())
                        .param("code", recovery.get(0)))
                .andExpect(redirectedUrl("/"));
        assertThat(countAudit("MFA_RECOVERY_USED", admin.getUsername()))
                .isGreaterThanOrEqualTo(1);

        // Same recovery code again: consumed, must fail
        MockHttpSession second = new MockHttpSession();
        mockMvc.perform(post("/login")
                        .session(second).with(csrf())
                        .param("username", admin.getUsername())
                        .param("password", "Test-Pass-123"))
                .andExpect(redirectedUrl("http://localhost:3000/mfa"));
        mockMvc.perform(post("/mfa")
                        .session(second).with(csrf())
                        .param("code", recovery.get(0)))
                .andExpect(redirectedUrl("/mfa?error=invalid"));
    }

    @Test
    void unenrolledAdminBootstrapsWithPasswordOnly() throws Exception {
        // Deployment bootstrap contract: the seeded admin has no TOTP secret,
        // yet prod runs with mfa.enabled=true and enforce-role=ADMIN. The
        // enforce-role gate restricts WHO MAY ENROLL, never who is challenged
        // (see MfaAwareAuthenticationSuccessHandler: challenge iff enrolled).
        // If this ever regresses, a fresh prod deploy locks its only admin out.
        assertThat(admin.isMfaEnabled()).isFalse();

        MockHttpSession session = new MockHttpSession();
        mockMvc.perform(post("/login")
                        .session(session).with(csrf())
                        .param("username", admin.getUsername())
                        .param("password", RAW_PASSWORD))
                .andExpect(redirectedUrl("/"));
        assertThat(session.getAttribute(MfaAuthenticationFilter.PENDING_ATTR)).isNull();
        assertThat(session.getAttribute("SPRING_SECURITY_CONTEXT")).isNotNull();

        // ...and from that session the admin can start MFA enrollment
        // (confirming it flips mfaEnabled, and the NEXT login is challenged,
        // closing the bootstrap window — see adminEnrollsAndCanLogInWithTotp).
        mockMvc.perform(post("/api/v1/account/mfa/enroll").with(userJwt(admin)))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/account/mfa/status").with(userJwt(admin)))
                .andExpect(jsonPath("$.canEnroll").value(true));
    }

    @Test
    void nonAdminCannotEnroll() throws Exception {
        mockMvc.perform(post("/api/v1/account/mfa/enroll").with(userJwt(plain)))
                .andExpect(status().isForbidden());
    }

    @Test
    void postMfaWithoutPendingRestartLogin() throws Exception {
        mockMvc.perform(post("/mfa").with(csrf()).param("code", "123456"))
                .andExpect(redirectedUrl("/login?error"));
    }

    // ---- helpers ----

    private MvcResult lastConfirm;

    private String enrollAdmin() throws Exception {
        MvcResult enroll = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll").with(userJwt(admin)))
                .andExpect(status().isOk())
                .andReturn();
        String secret = objectMapper.readTree(enroll.getResponse().getContentAsString())
                .get("secret").asText();
        lastConfirm = mockMvc.perform(
                        post("/api/v1/account/mfa/enroll/confirm")
                                .with(userJwt(admin))
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"code\":\"" + mfaService.currentCode(secret) + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return secret;
    }

    private String extractCookie(MvcResult result) {
        for (Cookie cookie : result.getResponse().getCookies()) {
            if (cookie.getName().equals(mfaProperties.cookieName())) {
                return cookie.getValue();
            }
        }
        return null;
    }

    private int countAudit(String eventType, String subject) {
        Integer n = jdbcTemplate.queryForObject(
                "select count(*) from audit_log where event_type = ? and subject = ?",
                Integer.class, eventType, subject);
        return n == null ? 0 : n;
    }

    private User ensureUser(String username, boolean withAdminRole) {
        createdUsernames.add(username);
        User u = new User(username, username + "@e2e.local",
                passwordEncoder.encode(RAW_PASSWORD));
        u.getRoles().add(roleRepository.findByName("USER")
                .orElseGet(() -> roleRepository.save(new Role("USER"))));
        if (withAdminRole) {
            u.getRoles().add(roleRepository.findByName("ADMIN")
                    .orElseGet(() -> roleRepository.save(new Role("ADMIN"))));
        }
        return userRepository.save(u);
    }
}
