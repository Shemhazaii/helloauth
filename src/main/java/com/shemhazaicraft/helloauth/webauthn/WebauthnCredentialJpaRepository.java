package com.shemhazaicraft.helloauth.webauthn;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface WebauthnCredentialJpaRepository
        extends JpaRepository<WebauthnCredentialEntity, byte[]> {

    WebauthnCredentialEntity findByCredentialId(byte[] credentialId);

    java.util.List<WebauthnCredentialEntity> findByUserIdOrderByCreatedAsc(UUID userId);
}
