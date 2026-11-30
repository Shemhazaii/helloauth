package com.shemhazaicraft.helloauth.configs;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * helloauth.webauthn.* — passkey (WebAuthn) relying-party settings.
 *
 * rp-id is the domain the browser binds credentials to (no scheme, no port),
 * e.g. "localhost" in dev or "auth.example.com" in prod. Keep it at the
 * registrable domain when apps live on subdomains, so one passkey works for
 * every app under it. allowed-origins extends the CORS list with any extra
 * origin whose clientDataJSON must be accepted.
 */
@ConfigurationProperties(prefix = "helloauth.webauthn")
public record WebAuthnProperties(
        String rpId,
        String rpName,
        List<String> allowedOrigins
) {
    public WebAuthnProperties {
        // No silent localhost default: dev yaml sets it explicitly and prod
        // must fail-fast via ProdSecretsValidator when the env var is unset.
        rpId = rpId == null || rpId.isBlank() ? null : rpId.trim();
        rpName = rpName == null || rpName.isBlank() ? "HelloAuth" : rpName.trim();
        allowedOrigins = allowedOrigins == null
                ? List.of()
                : allowedOrigins.stream()
                        .map(String::trim)
                        .filter(origin -> !origin.isEmpty())
                        .toList();
    }
}
