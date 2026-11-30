
package com.shemhazaicraft.helloauth.admin.client.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.util.Set;

public record CreateClientRequest(
        @NotBlank
        @Size(min = 3, max = 100)
        @Pattern(regexp = "^[a-zA-Z0-9._-]+$")
        String clientId,

        @NotBlank
        @Size(max = 200)
        String clientName,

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
