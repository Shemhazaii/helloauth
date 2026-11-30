package com.shemhazaicraft.helloauth.configs;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * helloauth.cors.* — browser origins allowed to call the API cross-origin.
 * Dev ships the local stack; prod drives this from HELLOAUTH_CORS_ORIGINS
 * (comma-separated) so deploying to a real domain is env-only.
 */
@ConfigurationProperties(prefix = "helloauth.cors")
public record CorsProperties(
        List<String> allowedOrigins
) {
    public CorsProperties {
        allowedOrigins = allowedOrigins == null
                ? List.of()
                : allowedOrigins.stream()
                        .map(String::trim)
                        .filter(origin -> !origin.isEmpty())
                        .toList();
    }
}
