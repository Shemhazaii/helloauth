package com.shemhazaicraft.helloauth.configs;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.env.Environment;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guards the SSO browser-session policy: the :9000 JSESSIONID is the single
 * cookie every client's silent re-auth depends on. Tomcat's default
 * 30-minute idle timeout + browser-scoped cookie made every idle user pay a
 * full password+MFA round-trip; the deployment must keep it long-lived and
 * persistent (Google-style).
 */
@SpringBootTest
class WebSessionPolicyTest {

    @Autowired
    private Environment environment;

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
}
