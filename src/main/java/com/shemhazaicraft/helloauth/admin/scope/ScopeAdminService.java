package com.shemhazaicraft.helloauth.admin.scope;

import com.shemhazaicraft.helloauth.scope.ScopeCatalog;
import com.shemhazaicraft.helloauth.scope.ScopeCatalogRepository;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@Transactional(readOnly = true)
public class ScopeAdminService {

    private final ScopeCatalogRepository scopeCatalogRepository;
    private final JdbcTemplate jdbcTemplate;

    public ScopeAdminService(
            ScopeCatalogRepository scopeCatalogRepository,
            JdbcTemplate jdbcTemplate
    ) {
        this.scopeCatalogRepository = scopeCatalogRepository;
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<ScopeAdminResponse> listScopes() {
        Map<String, List<String>> usage = scopeUsageByClientId();

        return scopeCatalogRepository.findAllByOrderByNameAsc().stream()
                .map(scope -> toResponse(
                        scope,
                        usage.getOrDefault(scope.getName(), List.of())
                ))
                .toList();
    }

    @Transactional
    public ScopeAdminResponse createScope(UpsertScopeRequest request) {
        String name = request.name().trim();

        if (scopeCatalogRepository.existsByName(name)) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "Scope already exists: " + name
            );
        }

        ScopeCatalog saved = scopeCatalogRepository.saveAndFlush(
                new ScopeCatalog(
                        name,
                        trimmedOrEmpty(request.description()),
                        false
                )
        );

        return toResponse(saved, List.of());
    }

    @Transactional
    public ScopeAdminResponse updateScope(String name, UpdateScopeRequest request) {
        ScopeCatalog scope = findScope(name);

        scope.setDescription(trimmedOrEmpty(request.description()));

        return toResponse(
                scopeCatalogRepository.saveAndFlush(scope),
                scopeUsageByClientId().getOrDefault(scope.getName(), List.of())
        );
    }

    @Transactional
    public void deleteScope(String name) {
        ScopeCatalog scope = findScope(name);

        if (scope.isBuiltin()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Built-in scope cannot be deleted: " + name
            );
        }

        List<String> usedBy =
                scopeUsageByClientId().getOrDefault(scope.getName(), List.of());

        if (!usedBy.isEmpty()) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "Scope is still assigned to clients: "
                            + String.join(", ", usedBy)
            );
        }

        scopeCatalogRepository.delete(scope);
    }

    ScopeCatalog findScope(String name) {
        return scopeCatalogRepository.findByName(name)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND,
                        "Scope not found: " + name
                ));
    }

    /**
     * scope name -> client_ids that have it. oauth2_registered_client.scopes
     * is a comma-separated string (JdbcRegisteredClientRepository format).
     */
    private Map<String, List<String>> scopeUsageByClientId() {
        Map<String, List<String>> usage = new LinkedHashMap<>();

        jdbcTemplate.query(
                "SELECT client_id, scopes FROM oauth2_registered_client",
                resultSet -> {
                    String clientId = resultSet.getString("client_id");
                    String scopes = resultSet.getString("scopes");

                    if (scopes == null || scopes.isBlank()) {
                        return;
                    }

                    for (String scope : scopes.split(",")) {
                        usage.computeIfAbsent(scope.trim(), k -> new ArrayList<>())
                                .add(clientId);
                    }
                }
        );

        return usage;
    }

    private String trimmedOrEmpty(String value) {
        return value == null ? "" : value.trim();
    }

    private ScopeAdminResponse toResponse(
            ScopeCatalog scope,
            List<String> usedByClientIds
    ) {
        return new ScopeAdminResponse(
                scope.getId(),
                scope.getName(),
                scope.getDescription(),
                scope.isBuiltin(),
                usedByClientIds,
                scope.getCreatedAt(),
                scope.getUpdatedAt()
        );
    }
}
