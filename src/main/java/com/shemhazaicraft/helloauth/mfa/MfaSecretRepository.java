package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.user.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface MfaSecretRepository extends JpaRepository<MfaSecret, UUID> {

    List<MfaSecret> findByUserAndConfirmedTrueOrderByCreatedAtAsc(User user);

    @Query("select s from MfaSecret s where s.user = :user and s.confirmed = false order by s.createdAt desc")
    Optional<MfaSecret> findLatestPendingByUser(User user);

    long countByUserAndConfirmedTrue(User user);

    @Transactional
    @Modifying
    void deleteByUserAndConfirmedFalse(User user);

    @Transactional
    @Modifying
    void deleteByUser(User user);
}
