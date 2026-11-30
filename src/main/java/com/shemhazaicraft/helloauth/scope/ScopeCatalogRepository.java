package com.shemhazaicraft.helloauth.scope;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ScopeCatalogRepository
        extends JpaRepository<ScopeCatalog, UUID> {

    Optional<ScopeCatalog> findByName(String name);

    boolean existsByName(String name);

    List<ScopeCatalog> findAllByOrderByNameAsc();
}
