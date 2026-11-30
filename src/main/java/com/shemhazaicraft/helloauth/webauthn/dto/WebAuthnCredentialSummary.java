package com.shemhazaicraft.helloauth.webauthn.dto;

import java.time.Instant;
import java.util.List;

/**
 * One enrolled passkey, as shown in the account UI. credentialId is the
 * base64url form of the raw id (what DELETE consumes).
 */
public record WebAuthnCredentialSummary(
        String credentialId,
        String label,
        List<String> transports,
        Instant created,
        Instant lastUsed
) {
}
