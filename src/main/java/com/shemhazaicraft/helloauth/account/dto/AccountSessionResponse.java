package com.shemhazaicraft.helloauth.account.dto;

import java.time.Instant;

public record AccountSessionResponse(
        String id,
        String clientId,
        String clientName,
        Instant startedAt,
        Instant lastActivityAt,
        Instant expiresAt,
        String device,
        String ip,
        boolean current
) {
}
