package com.shemhazaicraft.helloauth.webauthn;

import org.springframework.security.web.webauthn.api.AuthenticatorTransport;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutableCredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCose;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * JPA-backed {@link UserCredentialRepository}. The stock JDBC implementation
 * leans on legacy LobHandler APIs and a parallel user_entities table; this
 * adapter keeps credentials in our own Flyway-managed schema and ties them
 * straight to users.id (ON DELETE CASCADE).
 */
@Component
public class JpaUserCredentialRepository implements UserCredentialRepository {

    private final WebauthnCredentialJpaRepository jpaRepository;

    public JpaUserCredentialRepository(WebauthnCredentialJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    public void save(CredentialRecord record) {
        byte[] credentialId = record.getCredentialId().getBytes();
        WebauthnCredentialEntity entity = jpaRepository.findByCredentialId(credentialId);
        if (entity == null) {
            entity = new WebauthnCredentialEntity();
            entity.setCredentialId(credentialId);
            entity.setCreated(record.getCreated());
        }
        entity.setUserId(UuidBytes.toUuid(record.getUserEntityUserId()));
        entity.setPublicKey(record.getPublicKey().getBytes());
        entity.setSignatureCount(record.getSignatureCount());
        entity.setUvInitialized(record.isUvInitialized());
        entity.setBackupEligible(record.isBackupEligible());
        entity.setBackupState(record.isBackupState());
        entity.setAuthenticatorTransports(joinTransports(record.getTransports()));
        entity.setPublicKeyCredentialType(record.getCredentialType().getValue());
        entity.setAttestationObject(
                record.getAttestationObject() == null ? null : record.getAttestationObject().getBytes());
        entity.setAttestationClientDataJson(
                record.getAttestationClientDataJSON() == null
                        ? null
                        : record.getAttestationClientDataJSON().getBytes());
        entity.setLabel(record.getLabel());
        entity.setLastUsed(record.getLastUsed());
        jpaRepository.save(entity);
    }

    @Override
    public void delete(Bytes credentialId) {
        WebauthnCredentialEntity entity =
                jpaRepository.findByCredentialId(credentialId.getBytes());
        if (entity != null) {
            jpaRepository.delete(entity);
        }
    }

    @Override
    public CredentialRecord findByCredentialId(Bytes credentialId) {
        WebauthnCredentialEntity entity =
                jpaRepository.findByCredentialId(credentialId.getBytes());
        return entity == null ? null : toRecord(entity);
    }

    @Override
    public List<CredentialRecord> findByUserId(Bytes userId) {
        return jpaRepository
                .findByUserIdOrderByCreatedAsc(UuidBytes.toUuid(userId))
                .stream()
                .map(JpaUserCredentialRepository::toRecord)
                .toList();
    }

    private static CredentialRecord toRecord(WebauthnCredentialEntity entity) {
        return ImmutableCredentialRecord.builder()
                .credentialType(PublicKeyCredentialType.valueOf(entity.getPublicKeyCredentialType()))
                .credentialId(new Bytes(entity.getCredentialId()))
                .userEntityUserId(UuidBytes.toBytes(entity.getUserId()))
                .publicKey(new ImmutablePublicKeyCose(entity.getPublicKey()))
                .signatureCount(entity.getSignatureCount())
                .uvInitialized(entity.isUvInitialized())
                .transports(parseTransports(entity.getAuthenticatorTransports()))
                .backupEligible(entity.isBackupEligible())
                .backupState(entity.isBackupState())
                .attestationObject(entity.getAttestationObject() == null
                        ? null : new Bytes(entity.getAttestationObject()))
                .attestationClientDataJSON(entity.getAttestationClientDataJson() == null
                        ? null : new Bytes(entity.getAttestationClientDataJson()))
                .label(entity.getLabel())
                .created(entity.getCreated())
                .lastUsed(entity.getLastUsed())
                .build();
    }

    private static String joinTransports(Set<AuthenticatorTransport> transports) {
        if (transports == null || transports.isEmpty()) {
            return "";
        }
        return transports.stream()
                .map(AuthenticatorTransport::getValue)
                .sorted()
                .collect(Collectors.joining(","));
    }

    private static Set<AuthenticatorTransport> parseTransports(String stored) {
        if (stored == null || stored.isBlank()) {
            return new LinkedHashSet<>();
        }
        return Arrays.stream(stored.split(","))
                .map(String::trim)
                .filter(name -> !name.isEmpty())
                .map(AuthenticatorTransport::valueOf)
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }
}
