package com.shemhazaicraft.helloauth.user;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface UserRepository extends
        JpaRepository<User, UUID>,
        JpaSpecificationExecutor<User> {

    Optional<User> findByUsername(String username);

    Optional<User> findByHelloauthSub(String helloauthSub);

    Optional<User> findByEmail(String email);

    long countByEnabledTrue();

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);
}
