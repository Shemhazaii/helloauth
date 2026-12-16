package com.shemhazaicraft.helloauth.configs;

import com.shemhazaicraft.helloauth.mfa.PendingMfa;
import com.shemhazaicraft.helloauth.user.RoleRepository;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.session.Session;
import org.springframework.session.SessionRepository;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Guards the SSO session STORAGE contract (spring-session-jdbc): a login must
 * leave its HttpSession in the spring_session table — not in pod memory — and
 * custom session attributes (PendingMfa) must survive JDK serialization into
 * the BYTEA column and back. Together with WebSessionPolicyTest this pins
 * "backend restarts never drop live SSO sessions".
 */
@SpringBootTest
@AutoConfigureMockMvc
class SessionPersistenceIntegrationTest {

    private static final String RUN_TAG = "sess-persist-" + (System.nanoTime() % 1000000);
    private static final String RAW_PASSWORD = "Test-Pass-123";

    @Autowired private MockMvc mockMvc;
    @Autowired private UserRepository userRepository;
    @Autowired private RoleRepository roleRepository;
    @Autowired private PasswordEncoder passwordEncoder;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private SessionRepository<? extends Session> sessionRepository;

    @Test
    void loginSessionIsWrittenToPostgres() throws Exception {
        String username = RUN_TAG + "-user";
        User user = new User(username, username + "@e2e.local",
                passwordEncoder.encode(RAW_PASSWORD));
        user.getRoles().add(roleRepository.findByName("USER").orElseThrow());
        userRepository.saveAndFlush(user);
        try {
            MvcResult result = mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", username)
                            .param("password", RAW_PASSWORD))
                    .andExpect(status().is3xxRedirection())
                    .andReturn();

            String cookieRaw = result.getResponse().getCookie("JSESSIONID") != null
                    ? result.getResponse().getCookie("JSESSIONID").getValue()
                    : null;
            assertThat(cookieRaw).as("JSESSIONID cookie must be issued (cookies=%s redirect=%s)",
                    java.util.Arrays.toString(result.getResponse().getCookies()),
                    result.getResponse().getRedirectedUrl())
                    .isNotNull();

            // DefaultCookieSerializer base64-encodes the id on the wire; the
            // spring_session row and findById both use the RAW id.
            String sessionId = new String(java.util.Base64.getDecoder()
                    .decode(result.getResponse().getCookie("JSESSIONID").getValue()),
                    java.nio.charset.StandardCharsets.UTF_8);

            // The row must exist in Postgres, and the repository must be able
            // to rehydrate the session from it (deserializing the Spring
            // Security context).
            Integer rows = jdbcTemplate.queryForObject(
                    "select count(*) from spring_session where session_id = ?",
                    Integer.class, sessionId);
            assertThat(rows).as("session row in spring_session")
                    .isEqualTo(1);

            // SessionRepository<S> capture makes the fluent API unusable from
            // test code; erase through a raw local (warnings suppressed).
            @SuppressWarnings({"rawtypes", "unchecked"})
            SessionRepository rawRepo = sessionRepository;
            Object session = rawRepo.findById(sessionId);
            assertThat(session).as("reloaded from the JDBC store")
                    .isNotNull();
            Object securityContext =
                    ((Session) session).getAttribute("SPRING_SECURITY_CONTEXT");
            assertThat(securityContext)
                    .as("deserialized security context attribute")
                    .isNotNull();
        } finally {
            userRepository.findByUsername(username).ifPresent(userRepository::delete);
        }
    }

    @Test
    @SuppressWarnings({"rawtypes", "unchecked"})
    void pendingMfaAttributeSurvivesTheJdbcRoundTrip() {
        SessionRepository rawRepo = sessionRepository;
        Session created = rawRepo.createSession();
        created.setAttribute("pending-mfa-probe",
                new PendingMfa("round-trip-user", Instant.now(), 0));
        rawRepo.save(created);

        Object reloaded = rawRepo.findById(created.getId());
        assertThat(reloaded).isNotNull();
        Object attr = ((Session) reloaded).getAttribute("pending-mfa-probe");
        assertThat(attr).isInstanceOf(PendingMfa.class);
        assertThat(((PendingMfa) attr).username()).isEqualTo("round-trip-user");

        rawRepo.deleteById(created.getId());
    }
}
