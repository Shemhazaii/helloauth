package com.shemhazaicraft.helloauth.passwordreset;

import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.UUID;

public interface PasswordResetRepository extends JpaRepository<PasswordResetToken, UUID> {

    PasswordResetToken findByTokenHash(String tokenHash);

    long countByUserIdAndCreatedAtAfter(UUID userId, Instant after);

    long countByUserIdAndPurposeAndCreatedAtAfter(
            UUID userId,
            PasswordResetToken.Purpose purpose,
            Instant after
    );

    long countByRequestedIpAndPurposeAndCreatedAtAfter(
            String requestedIp,
            PasswordResetToken.Purpose purpose,
            Instant after
    );
}
