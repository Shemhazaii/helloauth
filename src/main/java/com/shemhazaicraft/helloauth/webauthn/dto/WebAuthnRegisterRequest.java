package com.shemhazaicraft.helloauth.webauthn.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;

/**
 * Browser output of navigator.credentials.create() plus a friendly label.
 */
public record WebAuthnRegisterRequest(
        @Size(max = 128) String label,
        @NotNull PublicKeyCredential<AuthenticatorAttestationResponse> credential
) {
}
