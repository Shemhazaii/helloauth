
package com.shemhazaicraft.helloauth.admin.client.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.List;
import java.util.Set;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record ClientAdminResponse(
        String id,
        String clientId,
        String clientName,
        Instant clientIdIssuedAt,
        boolean hasClientSecret,
        Instant clientSecretExpiresAt,
        Set<String> clientAuthenticationMethods,
        Set<String> authorizationGrantTypes,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        Set<String> scopes,
        boolean requireProofKey,
        boolean requireAuthorizationConsent,
        boolean hasLogo,
        String generatedClientSecret
) {}
