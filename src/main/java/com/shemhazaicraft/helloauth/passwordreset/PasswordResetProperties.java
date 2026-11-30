package com.shemhazaicraft.helloauth.passwordreset;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * helloauth.password-reset.* — token lifetime, per-user request budget and
 * the frontend base URL used to build reset/invite links.
 */
@ConfigurationProperties(prefix = "helloauth.password-reset")
public record PasswordResetProperties(
        Duration ttl,
        int maxRequestsPerWindow,
        Duration window,
        String webBaseUrl,
        /** Cap on public sign-ups per IP inside the budget window. */
        int signupIpLimit
) {
    public PasswordResetProperties {
        ttl = ttl == null ? Duration.ofMinutes(30) : ttl;
        maxRequestsPerWindow = maxRequestsPerWindow <= 0 ? 3 : maxRequestsPerWindow;
        window = window == null ? Duration.ofHours(1) : window;
        signupIpLimit = signupIpLimit <= 0 ? 10 : signupIpLimit;
        webBaseUrl = webBaseUrl == null || webBaseUrl.isBlank()
                ? "http://localhost:3000"
                : webBaseUrl.replaceAll("/+$", "");
    }
}
