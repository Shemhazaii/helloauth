package com.shemhazaicraft.helloauth.webauthn;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.webauthn.dto.WebAuthnCredentialSummary;
import com.shemhazaicraft.helloauth.webauthn.dto.WebAuthnRegisterRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.AuthenticatorTransport;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutableRelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@Service
public class AccountWebAuthnService {

    private final WebAuthnRelyingPartyOperations relyingPartyOperations;
    private final JpaUserCredentialRepository credentialRepository;
    private final WebauthnCredentialJpaRepository jpaRepository;
    private final WebAuthnChallengeStore challengeStore;
    private final AuditService auditService;

    public AccountWebAuthnService(
            WebAuthnRelyingPartyOperations relyingPartyOperations,
            JpaUserCredentialRepository credentialRepository,
            WebauthnCredentialJpaRepository jpaRepository,
            WebAuthnChallengeStore challengeStore,
            AuditService auditService
    ) {
        this.relyingPartyOperations = relyingPartyOperations;
        this.credentialRepository = credentialRepository;
        this.jpaRepository = jpaRepository;
        this.challengeStore = challengeStore;
        this.auditService = auditService;
    }

    public PublicKeyCredentialCreationOptions startRegistration(User user) {
        // The WebAuthn API resolves the identity from Authentication.getName();
        // on the JWT chain that would be the UUID subject, so hand it the
        // username explicitly instead.
        Authentication usernameAuth = new UsernamePasswordAuthenticationToken(
                user.getUsername(), null, List.of());
        PublicKeyCredentialCreationOptions options = relyingPartyOperations
                .createPublicKeyCredentialCreationOptions(
                        new ImmutablePublicKeyCredentialCreationOptionsRequest(usernameAuth));
        challengeStore.put(user.getId(), options);
        return options;
    }

    public WebAuthnCredentialSummary register(User user, WebAuthnRegisterRequest request) {
        PublicKeyCredentialCreationOptions options = challengeStore.consume(user.getId());
        if (options == null) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Registration challenge missing or expired; request new options first");
        }
        String label = request.label() == null || request.label().isBlank()
                ? "Passkey"
                : request.label().trim();
        CredentialRecord record = relyingPartyOperations.registerCredential(
                new ImmutableRelyingPartyRegistrationRequest(
                        options, new RelyingPartyPublicKey(request.credential(), label)));

        auditService.record(
                "WEBAUTHN_ENROLLED", "SUCCESS", user.getUsername(), null,
                "label=" + label);
        return toSummary(record);
    }

    public List<WebAuthnCredentialSummary> list(User user) {
        return jpaRepository.findByUserIdOrderByCreatedAsc(user.getId()).stream()
                .map(entity -> toSummary(new Bytes(entity.getCredentialId()),
                        entity.getLabel(),
                        entity.getAuthenticatorTransports(),
                        entity.getCreated(),
                        entity.getLastUsed()))
                .toList();
    }

    public void revoke(User user, String credentialId) {
        Bytes id;
        try {
            id = Bytes.fromBase64(credentialId);
        } catch (RuntimeException e) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Credential not found");
        }
        CredentialRecord record = credentialRepository.findByCredentialId(id);
        if (record == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Credential not found");
        }
        if (!UuidBytes.toUuid(record.getUserEntityUserId()).equals(user.getId())) {
            // Existence of someone else's credential is not leaked.
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Credential not found");
        }
        credentialRepository.delete(id);
        auditService.record(
                "WEBAUTHN_REVOKED", "SUCCESS", user.getUsername(), null,
                "label=" + record.getLabel());
    }

    private static WebAuthnCredentialSummary toSummary(CredentialRecord record) {
        return toSummary(record.getCredentialId(), record.getLabel(),
                String.join(",", record.getTransports().stream()
                        .map(AuthenticatorTransport::getValue).toList()),
                record.getCreated(), record.getLastUsed());
    }

    private static WebAuthnCredentialSummary toSummary(
            Bytes credentialId, String label, String transports,
            java.time.Instant created, java.time.Instant lastUsed
    ) {
        return new WebAuthnCredentialSummary(
                credentialId.toBase64UrlString(),
                label,
                transports == null || transports.isBlank()
                        ? List.of()
                        : List.of(transports.split(",")),
                created,
                lastUsed);
    }
}
