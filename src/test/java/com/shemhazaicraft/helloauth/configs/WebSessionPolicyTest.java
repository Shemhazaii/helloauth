package com.shemhazaicraft.helloauth.configs;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.env.Environment;
import org.springframework.session.SessionRepository;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guards the SSO browser-session policy: the :9000 JSESSIONID is the single
 * cookie every client's silent re-auth depends on. Tomcat's default
 * 30-minute idle timeout + browser-scoped cookie made every idle user pay a
 * full password+MFA round-trip; the deployment must keep it long-lived and
 * persistent (Google-style). The session itself must be Postgres-backed
 * (spring-session-jdbc) so backend restarts/rollouts never drop live SSO
 * sessions and replica count is not pinned to in-memory session locality.
 */
@SpringBootTest
class WebSessionPolicyTest {

    @Autowired
    private Environment environment;

    @Autowired
    private SessionRepository<?> sessionRepository;

    @Test
    void ssoBrowserSessionIsLongLivedAndPersistent() {
        Binder binder = Binder.get(environment);

        Duration timeout = binder
                .bind("server.servlet.session.timeout", Duration.class)
                .orElseThrow(() -> new AssertionError(
                        "server.servlet.session.timeout must be set explicitly"));
        Duration cookieMaxAge = binder
                .bind("server.servlet.session.cookie.max-age", Duration.class)
                .orElseThrow(() -> new AssertionError(
                        "the session cookie must be persistent (set max-age)"));

        assertThat(timeout)
                .as("SSO idle timeout")
                .isGreaterThanOrEqualTo(Duration.ofDays(14));
        assertThat(cookieMaxAge)
                .as("SSO cookie must survive browser close")
                .isGreaterThanOrEqualTo(Duration.ofDays(14));
    }

    @Test
    void ssoBrowserSessionIsStoredInPostgresNotPodMemory() {
        // Tomcat/standard-mode in-memory sessions vanish on every rollout;
        // the repository must be the JDBC one so sessions outlive the pod.
        assertThat(sessionRepository.getClass().getName())
                .as("SSO HttpSession must be spring-session-jdbc backed")
                .contains("JdbcIndexedSessionRepository");
    }

    @Test
    void springSessionTimeoutMatchesServletPolicy() {
        Binder binder = Binder.get(environment);
        Duration springTimeout = binder
                .bind("spring.session.timeout", Duration.class)
                .orElseThrow(() -> new AssertionError(
                        "spring.session.timeout governs the JDBC session store; "
                                + "it must be set explicitly alongside the servlet timeout"));
        assertThat(springTimeout)
                .as("spring-session repository idle timeout")
                .isGreaterThanOrEqualTo(Duration.ofDays(14));
    }
}
