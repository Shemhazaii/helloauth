package com.shemhazaicraft.helloauth.webauthn;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "webauthn_credentials")
@Getter
@Setter
public class WebauthnCredentialEntity {

    @Id
    @Column(name = "credential_id", nullable = false, columnDefinition = "bytea")
    private byte[] credentialId;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    @Column(name = "public_key", nullable = false, columnDefinition = "bytea")
    private byte[] publicKey;

    @Column(name = "signature_count", nullable = false)
    private long signatureCount;

    @Column(name = "uv_initialized", nullable = false)
    private boolean uvInitialized;

    @Column(name = "backup_eligible", nullable = false)
    private boolean backupEligible;

    @Column(name = "backup_state", nullable = false)
    private boolean backupState;

    @Column(name = "authenticator_transports", nullable = false)
    private String authenticatorTransports = "";

    @Column(name = "public_key_credential_type", nullable = false)
    private String publicKeyCredentialType = "public-key";

    @Column(name = "attestation_object", columnDefinition = "bytea")
    private byte[] attestationObject;

    @Column(name = "attestation_client_data_json", columnDefinition = "bytea")
    private byte[] attestationClientDataJson;

    @Column(name = "label", length = 128)
    private String label;

    @Column(name = "created", nullable = false)
    private Instant created;

    @Column(name = "last_used")
    private Instant lastUsed;
}
