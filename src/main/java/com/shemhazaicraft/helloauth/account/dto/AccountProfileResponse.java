package com.shemhazaicraft.helloauth.account.dto;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record AccountProfileResponse(
        UUID id,
        String username,
        String email,
        boolean enabled,
        List<String> roles,
        boolean hasPicture,
        Instant createdAt,
        Instant updatedAt
) {
}
