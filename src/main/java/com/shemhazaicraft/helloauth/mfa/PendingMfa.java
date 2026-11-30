package com.shemhazaicraft.helloauth.mfa;

import java.time.Instant;

/**
 * Marker stored in the HTTP session between password success and MFA
 * completion. While this attribute exists the session is NOT authenticated.
 */
public record PendingMfa(
        String username,
        Instant requestedAt,
        int failures
) {
}
