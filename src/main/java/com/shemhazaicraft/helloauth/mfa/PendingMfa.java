package com.shemhazaicraft.helloauth.mfa;

import java.io.Serializable;
import java.time.Instant;

/**
 * Marker stored in the HTTP session between password success and MFA
 * completion. While this attribute exists the session is NOT authenticated.
 * Must stay Serializable: session attributes are JDK-serialized into the
 * spring_session_attributes table (spring-session-jdbc).
 */
public record PendingMfa(
        String username,
        Instant requestedAt,
        int failures
) implements Serializable {
    private static final long serialVersionUID = 1L;
}
