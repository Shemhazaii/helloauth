package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.user.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface MfaPairingCodeRepository extends JpaRepository<MfaPairingCode, UUID> {

    Optional<MfaPairingCode> findByCodeHash(String codeHash);

    void deleteByUser(User user);
}
