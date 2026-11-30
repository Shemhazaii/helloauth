package com.shemhazaicraft.helloauth.admin.scope;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record ScopeAdminResponse(
        UUID id,
        String name,
        String description,
        boolean builtin,
        List<String> usedByClientIds,
        Instant createdAt,
        Instant updatedAt
) {}
