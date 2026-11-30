package com.shemhazaicraft.helloauth.webauthn;

import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.stereotype.Component;

import java.util.UUID;

/**
 * Bridges the WebAuthn user-entity view onto our existing users table so
 * there is exactly one identity store. User lifecycle (create/delete) stays
 * with the account/admin APIs — this repository never provisions users.
 */
@Component
public class UserEntityBridgeRepository implements PublicKeyCredentialUserEntityRepository {

    private final UserRepository userRepository;

    public UserEntityBridgeRepository(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public PublicKeyCredentialUserEntity findById(Bytes id) {
        UUID userId;
        try {
            userId = UuidBytes.toUuid(id);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return userRepository.findById(userId)
                .map(UserEntityBridgeRepository::toEntity)
                .orElse(null);
    }

    @Override
    public PublicKeyCredentialUserEntity findByUsername(String username) {
        User user = userRepository.findByUsername(username).orElse(null);
        return user == null ? null : toEntity(user);
    }

    @Override
    public void save(PublicKeyCredentialUserEntity entity) {
        // Users are provisioned by the account/admin APIs; a WebAuthn flow
        // must never mint an identity implicitly.
        throw new UnsupportedOperationException(
                "user entities are managed by the account APIs");
    }

    @Override
    public void delete(Bytes id) {
        // Deleting the user row cascades to credentials via FK; deleting the
        // identity here would bypass the account API's own audit trail.
        throw new UnsupportedOperationException(
                "user entities are managed by the account APIs");
    }

    private static PublicKeyCredentialUserEntity toEntity(User user) {
        return ImmutablePublicKeyCredentialUserEntity.builder()
                .id(UuidBytes.toBytes(user.getId()))
                .name(user.getUsername())
                .displayName(user.getUsername())
                .build();
    }
}
