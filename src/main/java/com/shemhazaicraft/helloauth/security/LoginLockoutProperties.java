package com.shemhazaicraft.helloauth.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * Login brute-force protection, computed from audit_log LOGIN_FAILURE rows
 * (sliding window, no separate counters table).
 *
 * A username is locked once it accrues maxAttempts failures inside window;
 * the lock lifts by itself as the failures age out of the window. The same
 * idea applies per client IP at ipMaxAttempts/ipWindow, enforced before
 * credentials are even checked.
 */
@ConfigurationProperties(prefix = "helloauth.security.login-lockout")
public record LoginLockoutProperties(
        boolean enabled,
        int maxAttempts,
        Duration window,
        int ipMaxAttempts,
        Duration ipWindow
) {
}
