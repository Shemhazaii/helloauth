package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.user.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface MfaPushChallengeRepository extends JpaRepository<MfaPushChallenge, UUID> {

    @Query("""
            select c from MfaPushChallenge c
            where c.user = :user and c.status = :status and c.expiresAt > :now
            order by c.createdAt desc
            """)
    List<MfaPushChallenge> findActiveByUserAndStatus(User user, String status, Instant now);

    Optional<MfaPushChallenge> findByIdAndUser(UUID id, User user);

    Optional<MfaPushChallenge> findByIdAndSessionId(UUID id, String sessionId);

    List<MfaPushChallenge> findBySessionIdOrderByCreatedAtDesc(String sessionId);
}
