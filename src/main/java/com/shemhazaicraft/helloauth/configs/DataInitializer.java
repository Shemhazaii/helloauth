package com.shemhazaicraft.helloauth.configs;

import com.shemhazaicraft.helloauth.scope.ScopeCatalog;
import com.shemhazaicraft.helloauth.scope.ScopeCatalogRepository;
import com.shemhazaicraft.helloauth.user.Role;
import com.shemhazaicraft.helloauth.user.RoleRepository;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.List;

@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner initializeData(
            RoleRepository roleRepository,
            UserRepository userRepository,
            ScopeCatalogRepository scopeCatalogRepository,
            JdbcTemplate jdbcTemplate,
            PasswordEncoder passwordEncoder
    ) {
        return args -> {

            Role userRole = roleRepository
                    .findByName("USER")
                    .orElseGet(() ->
                            roleRepository.save(
                                    new Role("USER")
                            )
                    );

            Role adminRole = roleRepository
                    .findByName("ADMIN")
                    .orElseGet(() ->
                            roleRepository.save(
                                    new Role("ADMIN")
                            )
                    );

            if (!userRepository.existsByUsername("admin")) {

                User admin = new User(
                        "admin",
                        "admin@localhost",
                        passwordEncoder.encode("admin123")
                );

                admin.getRoles().add(userRole);
                admin.getRoles().add(adminRole);

                userRepository.save(admin);
            } else {
                // Self-heal: older seeds created 'admin' before ADMIN existed.
                User admin = userRepository.findByUsername("admin")
                        .orElseThrow();

                boolean hasAdminRole = admin.getRoles().stream()
                        .anyMatch(role -> "ADMIN".equals(role.getName()));

                if (!hasAdminRole) {
                    admin.getRoles().add(adminRole);
                    userRepository.save(admin);
                }
            }

            seedBuiltInScopes(scopeCatalogRepository);
            selfHealScopesFromClients(scopeCatalogRepository, jdbcTemplate);
        };
    }

    private void seedBuiltInScopes(ScopeCatalogRepository scopeCatalogRepository) {
        for (ScopeCatalog seed : List.of(
                new ScopeCatalog(
                        "openid",
                        "Confirm your identity when signing in",
                        true
                ),
                new ScopeCatalog(
                        "profile",
                        "See your username and profile picture",
                        true
                ),
                new ScopeCatalog(
                        "email",
                        "See your email address",
                        true
                ),
                new ScopeCatalog(
                        "offline_access",
                        "Stay signed in on this app until you sign out",
                        true
                )
        )) {
            if (!scopeCatalogRepository.existsByName(seed.getName())) {
                scopeCatalogRepository.save(seed);
            }
        }
    }

    /**
     * Any scope already assigned to a registered client but missing from
     * the catalog gets registered (non-builtin) so validation stays
     * consistent for pre-existing clients.
     */
    private void selfHealScopesFromClients(
            ScopeCatalogRepository scopeCatalogRepository,
            JdbcTemplate jdbcTemplate
    ) {
        List<String> scopeStrings = jdbcTemplate.queryForList(
                "SELECT scopes FROM oauth2_registered_client",
                String.class
        );

        for (String scopes : scopeStrings) {
            if (scopes == null || scopes.isBlank()) {
                continue;
            }

            for (String scope : scopes.split(",")) {
                String trimmed = scope.trim();

                if (!trimmed.isEmpty()
                        && !scopeCatalogRepository.existsByName(trimmed)) {
                    scopeCatalogRepository.save(
                            new ScopeCatalog(trimmed, "", false)
                    );
                }
            }
        }
    }
}
