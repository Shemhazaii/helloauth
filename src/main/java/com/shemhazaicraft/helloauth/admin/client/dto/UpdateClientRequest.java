
package com.shemhazaicraft.helloauth.admin.client.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;

import java.util.Set;

public record UpdateClientRequest(
        @NotBlank
        @Size(max = 200)
        String clientName,

        // null = keep existing secret; provide value to rotate
        @Size(min = 8, max = 200)
        String clientSecret,

        Set<String> clientAuthenticationMethods,

        @NotEmpty
        Set<String> authorizationGrantTypes,

        Set<String> redirectUris,

        Set<String> postLogoutRedirectUris,

        Set<String> scopes,

        Boolean requireProofKey,

        Boolean requireAuthorizationConsent
) {}
