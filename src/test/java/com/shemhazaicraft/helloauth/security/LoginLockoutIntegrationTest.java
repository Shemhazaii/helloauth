package com.shemhazaicraft.helloauth.security;

import com.shemhazaicraft.helloauth.audit.AuditLogEntry;
import com.shemhazaicraft.helloauth.audit.AuditLogRepository;
import com.shemhazaicraft.helloauth.audit.AuditService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "helloauth.security.login-lockout.enabled=true",
        "helloauth.security.login-lockout.max-attempts=3",
        "helloauth.security.login-lockout.window=3s",
        "helloauth.security.login-lockout.ip-max-attempts=4",
        "helloauth.security.login-lockout.ip-window=10m"
})
class LoginLockoutIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AuditLogRepository auditLogRepository;

    private void badLogin(String username, String xff) throws Exception {
        var request = post("/login")
                .param("username", username)
                .param("password", "definitely-wrong")
                .with(csrf());
        if (xff != null) {
            request.header("X-Forwarded-For", xff);
        }
        mockMvc.perform(request)
                .andExpect(status().is3xxRedirection());
    }

    private static String uniqueIp() {
        long n = System.nanoTime();
        return "10.77." + ((n >>> 10) % 250) + "." + ((n >>> 32) % 250);
    }

    @Test
    void repeatedFailuresLockTheUsernameUntilTheWindowAgesOut() throws Exception {
        // Unique subject and IP per run so leftover rows from other runs or
        // other test classes (shared dev DB) can't trip either policy.
        String username = "lockout-it-" + System.nanoTime();
        String ip = uniqueIp();

        // max-attempts=3: the first three are plain credential failures.
        for (int i = 0; i < 3; i++) {
            badLogin(username, ip);
        }

        // Fourth attempt is pre-rejected by the lock, even before credentials.
        mockMvc.perform(post("/login")
                        .param("username", username)
                        .param("password", "definitely-wrong")
                        .header("X-Forwarded-For", ip)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error=locked"));

        assertThat(failuresFor(username, "LockedException")).isNotEmpty();
        int lockedRejections = failuresFor(username, "LockedException").size();

        // Hammering the locked account must not count toward the window,
        // so after the 3s window ages out the username is usable again.
        Thread.sleep(3500);
        mockMvc.perform(post("/login")
                        .param("username", username)
                        .param("password", "definitely-wrong")
                        .header("X-Forwarded-For", ip)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error"));

        // Exactly one LockedException row came from the locked attempt,
        // and after expiry the failure is a BadCredentials again.
        assertThat(failuresFor(username, "LockedException"))
                .hasSize(lockedRejections);
        assertThat(failuresFor(username, "BadCredentialsException")).hasSize(4);
    }

    @Test
    void throttleBlocksFurtherLoginAttemptsFromTheSameIp() throws Exception {
        // Unique source IP via X-Forwarded-For keeps this test isolated
        // from every other test's failures recorded from 127.0.0.1.
        String ip = uniqueIp();
        String subjectBase = "throttle-it-" + System.nanoTime();

        // ip-max-attempts=4: four failures from this IP still authenticate normally.
        for (int i = 0; i < 4; i++) {
            badLogin(subjectBase + "-" + i, ip);
        }

        // Fifth attempt never reaches credential checking.
        mockMvc.perform(post("/login")
                        .param("username", subjectBase + "-x")
                        .param("password", "whatever")
                        .header("X-Forwarded-For", ip)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login?error=too_many_requests"));

        List<AuditLogEntry> throttled = auditLogRepository.findAll().stream()
                .filter(e -> AuditService.LOGIN_THROTTLED.equals(e.getEventType())
                        && ip.equals(e.getIp()))
                .toList();
        assertThat(throttled).hasSize(1);

        // The blocked attempt did not produce a fifth LOGIN_FAILURE row.
        assertThat(auditLogRepository.findAll().stream()
                .filter(e -> AuditService.LOGIN_FAILURE.equals(e.getEventType())
                        && ip.equals(e.getIp())
                        && e.getOccurredAt().isAfter(Instant.now().minusSeconds(60)))
                .count())
                .isEqualTo(4);
    }

    private List<AuditLogEntry> failuresFor(String username, String detail) {
        Instant since = Instant.now().minusSeconds(120);
        return auditLogRepository.findAll().stream()
                .filter(e -> AuditService.LOGIN_FAILURE.equals(e.getEventType())
                        && username.equals(e.getSubject())
                        && e.getOccurredAt().isAfter(since)
                        && (detail == null || detail.equals(e.getDetail())))
                .toList();
    }
}
