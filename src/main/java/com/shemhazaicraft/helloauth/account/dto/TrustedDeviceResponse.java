package com.shemhazaicraft.helloauth.account.dto;

import java.time.Instant;
import java.util.UUID;

public record TrustedDeviceResponse(
        UUID id,
        String userAgent,
        String ipAddress,
        Instant createdAt,
        Instant expiresAt
) {
}
