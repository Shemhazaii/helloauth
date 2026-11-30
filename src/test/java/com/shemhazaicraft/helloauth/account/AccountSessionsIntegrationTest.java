package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.user.Role;
import com.shemhazaicraft.helloauth.user.RoleRepository;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class AccountSessionsIntegrationTest {

    private static final String SESSION_ID_PREFIX = "e2e-session-test-";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RoleRepository roleRepository;

    private User userA;
    private User userB;
    private String internalClientId;

    private RequestPostProcessor userJwt(User user) {
        return jwt().jwt(jwt -> jwt.claim("sub", user.getId().toString()));
    }

    @BeforeEach
    void seedUsersAndSessions() {
        userA = ensureUser("e2e-sessions-a");
        userB = ensureUser("e2e-sessions-b");

        internalClientId = jdbcTemplate.queryForObject(
                "select id from oauth2_registered_client where client_id = ?",
                String.class, "helloauth-account");

        insertSession(SESSION_ID_PREFIX + "a1", userA.getUsername(),
                "Chrome on Linux", "10.98.0.1");
        insertSession(SESSION_ID_PREFIX + "b1", userB.getUsername(),
                null, null);
    }

    @AfterEach
    void cleanup() {
        jdbcTemplate.update(
                "DELETE FROM oauth_session_device WHERE authorization_id LIKE ?",
                SESSION_ID_PREFIX + "%");
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE id LIKE ?",
                SESSION_ID_PREFIX + "%");
    }

    @Test
    void anonymousIsRejected() throws Exception {
        mockMvc.perform(get("/api/v1/account/sessions"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void listShowsOnlyOwnActiveSessionsWithDevice() throws Exception {
        mockMvc.perform(get("/api/v1/account/sessions").with(userJwt(userA)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].id").value(SESSION_ID_PREFIX + "a1"))
                .andExpect(jsonPath("$[0].clientId").value("helloauth-account"))
                .andExpect(jsonPath("$[0].device").value("Chrome on Linux"))
                .andExpect(jsonPath("$[0].ip").value("10.98.0.1"))
                .andExpect(jsonPath("$[0].expiresAt").exists());

        // The other user's session is not visible at all.
        mockMvc.perform(get("/api/v1/account/sessions").with(userJwt(userB)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.id == '" + SESSION_ID_PREFIX + "a1')]")
                        .doesNotExist());
    }

    @Test
    void cannotRevokeAnotherUsersSession() throws Exception {
        String bSession = SESSION_ID_PREFIX + "b1";

        mockMvc.perform(delete("/api/v1/account/sessions/" + bSession)
                        .with(userJwt(userA)))
                .andExpect(status().isNotFound());

        Integer stillThere = jdbcTemplate.queryForObject(
                "select count(*) from oauth2_authorization where id = ?",
                Integer.class, bSession);
        assertThat(stillThere).isEqualTo(1);
    }

    @Test
    void revokeOwnSessionDeletesTokensAndDeviceRow() throws Exception {
        String aSession = SESSION_ID_PREFIX + "a1";

        mockMvc.perform(delete("/api/v1/account/sessions/" + aSession)
                        .with(userJwt(userA)))
                .andExpect(status().isNoContent());

        assertThat(jdbcTemplate.queryForObject(
                "select count(*) from oauth2_authorization where id = ?",
                Integer.class, aSession)).isZero();
        assertThat(jdbcTemplate.queryForObject(
                "select count(*) from oauth_session_device where authorization_id = ?",
                Integer.class, aSession)).isZero();
    }

    private User ensureUser(String username) {
        return userRepository.findByUsername(username)
                .orElseGet(() -> {
                    User u = new User(username, username + "@e2e.local",
                            "{noop}x");
                    u.getRoles().add(userRole());
                    return userRepository.save(u);
                });
    }

    private Role userRole() {
        return roleRepository.findByName("USER")
                .orElseGet(() -> roleRepository.save(new Role("USER")));
    }

    private void insertSession(
            String id,
            String principal,
            String userAgent,
            String ip
    ) {
        jdbcTemplate.update(
                """
                insert into oauth2_authorization
                    (id, registered_client_id, principal_name,
                     authorization_grant_type, authorization_code_issued_at,
                     access_token_value, access_token_expires_at)
                values (?, ?, ?, 'authorization_code', CURRENT_TIMESTAMP,
                        'fake-token', CURRENT_TIMESTAMP + interval '15 minutes')
                """,
                id, internalClientId, principal);

        jdbcTemplate.update(
                """
                insert into oauth_session_device
                    (authorization_id, registered_client_id, subject,
                     user_agent, ip, started_at)
                values (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT (authorization_id) DO NOTHING
                """,
                id, internalClientId, principal, userAgent, ip);
    }
}
