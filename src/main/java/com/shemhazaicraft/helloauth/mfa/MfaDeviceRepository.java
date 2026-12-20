package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.user.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface MfaDeviceRepository extends JpaRepository<MfaDevice, UUID> {

    Optional<MfaDevice> findByDeviceSecretHash(String deviceSecretHash);

    List<MfaDevice> findByUserAndRevokedAtIsNullOrderByCreatedAtDesc(User user);

    boolean existsByUserAndRevokedAtIsNull(User user);

    void deleteByUser(User user);
}
