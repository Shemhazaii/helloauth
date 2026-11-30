package com.shemhazaicraft.helloauth.account.dto;

import java.util.List;

public record AccountConsentResponse(
        String clientId,
        String clientName,
        List<String> scopes,
        boolean hasLogo
) {
}
