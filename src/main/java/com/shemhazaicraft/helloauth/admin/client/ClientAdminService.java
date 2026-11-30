
package com.shemhazaicraft.helloauth.admin.client;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.admin.client.dto.ClientAdminResponse;
import com.shemhazaicraft.helloauth.admin.client.dto.CreateClientRequest;
import com.shemhazaicraft.helloauth.admin.client.dto.UpdateClientRequest;
import com.shemhazaicraft.helloauth.scope.ScopeCatalogRepository;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.UUID;

@Service
@Transactional(readOnly = true)
public class ClientAdminService {

    private static final Set<String> ALLOWED_GRANT_TYPES = Set.of(
            "authorization_code",
            "client_credentials",
            "refresh_token"
    );

    private static final Set<String> ALLOWED_AUTH_METHODS = Set.of(
            "client_secret_basic",
            "client_secret_post",
            "client_secret_jwt",
            "private_key_jwt",
            "none"
    );

    private static final Set<String> SECRET_AUTH_METHODS = Set.of(
            "client_secret_basic",
            "client_secret_post",
            "client_secret_jwt"
    );

    private static final Set<String> DEFAULT_SCOPES = Set.of(
            OidcScopes.OPENID,
            OidcScopes.PROFILE,
            OidcScopes.EMAIL
    );

    private final RegisteredClientRepository registeredClientRepository;
    private final JdbcTemplate jdbcTemplate;
    private final PasswordEncoder passwordEncoder;
    private final ClientLogoService clientLogoService;
    private final ScopeCatalogRepository scopeCatalogRepository;
    private final AuditService auditService;
    private final SecureRandom secureRandom = new SecureRandom();

    public ClientAdminService(
            RegisteredClientRepository registeredClientRepository,
            JdbcTemplate jdbcTemplate,
            PasswordEncoder passwordEncoder,
            ClientLogoService clientLogoService,
            ScopeCatalogRepository scopeCatalogRepository,
            AuditService auditService
    ) {
        this.registeredClientRepository = registeredClientRepository;
        this.jdbcTemplate = jdbcTemplate;
        this.passwordEncoder = passwordEncoder;
        this.clientLogoService = clientLogoService;
        this.scopeCatalogRepository = scopeCatalogRepository;
        this.auditService = auditService;
    }

    public List<ClientAdminResponse> findClients() {
        List<String> clientIds = jdbcTemplate.queryForList(
                "SELECT client_id FROM oauth2_registered_client ORDER BY client_id",
                String.class
        );

        return clientIds.stream()
                .map(registeredClientRepository::findByClientId)
                .filter(java.util.Objects::nonNull)
                .map(client -> toResponse(client, null))
                .toList();
    }

    public ClientAdminResponse findClientByClientId(String clientId) {
        return toResponse(findRegisteredClient(clientId), null);
    }

    @Transactional
    public ClientAdminResponse createClient(CreateClientRequest request) {

        validateGrantTypes(request.authorizationGrantTypes());
        validateAuthMethods(request.clientAuthenticationMethods());

        if (registeredClientRepository.findByClientId(request.clientId()) != null) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "Client already exists: " + request.clientId()
            );
        }

        Set<String> authMethods = request.clientAuthenticationMethods() == null
                || request.clientAuthenticationMethods().isEmpty()
                ? Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue())
                : request.clientAuthenticationMethods();

        Set<String> scopes = request.scopes() == null || request.scopes().isEmpty()
                ? DEFAULT_SCOPES
                : request.scopes();

        validateScopesInCatalog(scopes);

        boolean isPublicClient = authMethods.contains(
                ClientAuthenticationMethod.NONE.getValue()
        );

        boolean requireProofKey = isPublicClient
                || Boolean.TRUE.equals(request.requireProofKey());

        boolean requireConsent = !Boolean.FALSE.equals(
                request.requireAuthorizationConsent()
        );

        validateRedirectUris(request.authorizationGrantTypes(), request.redirectUris());

        String generatedSecret = null;
        String clientSecret = request.clientSecret();

        boolean needsSecret = authMethods.stream().anyMatch(SECRET_AUTH_METHODS::contains);

        if (needsSecret && clientSecret == null) {
            generatedSecret = generateClientSecret();
            clientSecret = generatedSecret;
        }

        RegisteredClient.Builder builder = RegisteredClient
                .withId(UUID.randomUUID().toString())
                .clientId(request.clientId())
                .clientName(request.clientName())
                .clientSettings(
                        ClientSettings.builder()
                                .requireProofKey(requireProofKey)
                                .requireAuthorizationConsent(requireConsent)
                                .build()
                );

        if (clientSecret != null) {
            builder.clientSecret(passwordEncoder.encode(clientSecret));
        }

        authMethods.forEach(
                method -> builder.clientAuthenticationMethod(
                        new ClientAuthenticationMethod(method)
                )
        );
        request.authorizationGrantTypes().forEach(
                grantType -> builder.authorizationGrantType(
                        new AuthorizationGrantType(grantType)
                )
        );

        if (request.redirectUris() != null) {
            request.redirectUris().forEach(builder::redirectUri);
        }

        if (request.postLogoutRedirectUris() != null) {
            request.postLogoutRedirectUris().forEach(builder::postLogoutRedirectUri);
        }

        scopes.forEach(builder::scope);

        RegisteredClient saved = builder.build();
        registeredClientRepository.save(saved);

        auditService.record(
                AuditService.CLIENT_CREATED,
                AuditService.SUCCESS,
                saved.getClientId(),
                saved.getClientId(),
                "name=" + saved.getClientName()
        );

        return toResponse(saved, generatedSecret);
    }

    @Transactional
    public ClientAdminResponse updateClient(String clientId, UpdateClientRequest request) {

        RegisteredClient existing = findRegisteredClient(clientId);

        validateGrantTypes(request.authorizationGrantTypes());
        validateAuthMethods(request.clientAuthenticationMethods());
        validateRedirectUris(request.authorizationGrantTypes(), request.redirectUris());

        Set<String> authMethods = request.clientAuthenticationMethods() == null
                || request.clientAuthenticationMethods().isEmpty()
                ? methodValues(existing)
                : request.clientAuthenticationMethods();

        boolean isPublicClient = authMethods.contains(
                ClientAuthenticationMethod.NONE.getValue()
        );

        boolean requireProofKey = isPublicClient
                || Boolean.TRUE.equals(request.requireProofKey());

        boolean requireConsent = !Boolean.FALSE.equals(
                request.requireAuthorizationConsent()
        );

        Set<String> scopes = request.scopes() == null || request.scopes().isEmpty()
                ? existing.getScopes()
                : request.scopes();

        validateScopesInCatalog(scopes);

        String clientSecret = request.clientSecret() == null
                ? existing.getClientSecret()
                : passwordEncoder.encode(request.clientSecret());

        String newId = existing.getId();

        RegisteredClient.Builder builder = RegisteredClient
                .withId(newId)
                .clientId(existing.getClientId())
                .clientIdIssuedAt(existing.getClientIdIssuedAt())
                .clientName(request.clientName())
                // withSettings keeps custom keys (e.g. logo object key) across updates
                .clientSettings(
                        ClientSettings.withSettings(
                                        existing.getClientSettings().getSettings()
                                )
                                .requireProofKey(requireProofKey)
                                .requireAuthorizationConsent(requireConsent)
                                .build()
                );

        if (clientSecret != null) {
            builder.clientSecret(clientSecret);
        }

        authMethods.forEach(
                method -> builder.clientAuthenticationMethod(
                        new ClientAuthenticationMethod(method)
                )
        );
        request.authorizationGrantTypes().forEach(
                grantType -> builder.authorizationGrantType(
                        new AuthorizationGrantType(grantType)
                )
        );

        if (request.redirectUris() != null) {
            request.redirectUris().forEach(builder::redirectUri);
        }

        if (request.postLogoutRedirectUris() != null) {
            request.postLogoutRedirectUris().forEach(builder::postLogoutRedirectUri);
        }

        scopes.forEach(builder::scope);

        RegisteredClient updated = builder.build();

        // JdbcRegisteredClientRepository.save() upserts on existing id (SAS 7.x)
        registeredClientRepository.save(updated);

        auditService.record(
                AuditService.CLIENT_UPDATED,
                AuditService.SUCCESS,
                updated.getClientId(),
                updated.getClientId(),
                "name=" + updated.getClientName()
        );

        return toResponse(updated, null);
    }

    @Transactional
    public void deleteClient(String clientId) {

        RegisteredClient existing = findRegisteredClient(clientId);

        // oauth2_authorization and oauth2_authorization_consent have FKs
        // pointing at registered_client_id; remove them first.
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE registered_client_id = ?",
                existing.getId()
        );
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization_consent WHERE registered_client_id = ?",
                existing.getId()
        );
        jdbcTemplate.update(
                "DELETE FROM oauth2_registered_client WHERE id = ?",
                existing.getId()
        );

        clientLogoService.deleteLogoObjects(existing);

        auditService.record(
                AuditService.CLIENT_DELETED,
                AuditService.SUCCESS,
                clientId,
                clientId,
                "name=" + existing.getClientName()
        );
    }

    @Transactional
    public ClientAdminResponse uploadLogo(String clientId, MultipartFile file) {
        RegisteredClient updated =
                clientLogoService.uploadLogo(findRegisteredClient(clientId), file);
        return toResponse(updated, null);
    }

    @Transactional
    public ClientAdminResponse deleteLogo(String clientId) {
        RegisteredClient updated =
                clientLogoService.deleteLogo(findRegisteredClient(clientId));
        return toResponse(updated, null);
    }

    private RegisteredClient findRegisteredClient(String clientId) {
        RegisteredClient client = registeredClientRepository.findByClientId(clientId);

        if (client == null) {
            throw new ResponseStatusException(
                    HttpStatus.NOT_FOUND,
                    "Client not found: " + clientId
            );
        }

        return client;
    }

    private void validateGrantTypes(Set<String> grantTypes) {
        if (grantTypes == null || grantTypes.isEmpty()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "authorizationGrantTypes must not be empty"
            );
        }

        for (String grantType : grantTypes) {
            if (!ALLOWED_GRANT_TYPES.contains(grantType)) {
                throw new ResponseStatusException(
                        HttpStatus.BAD_REQUEST,
                        "Unsupported grant type: " + grantType
                );
            }
        }
    }

    private void validateAuthMethods(Set<String> authMethods) {
        if (authMethods == null) {
            return;
        }

        for (String method : authMethods) {
            if (!ALLOWED_AUTH_METHODS.contains(method)) {
                throw new ResponseStatusException(
                        HttpStatus.BAD_REQUEST,
                        "Unsupported client authentication method: " + method
                );
            }
        }
    }

    private void validateRedirectUris(
            Set<String> grantTypes,
            Set<String> redirectUris
    ) {
        if (grantTypes.contains(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
                && (redirectUris == null || redirectUris.isEmpty())) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "redirectUris are required for the authorization_code grant"
            );
        }
    }

    /**
     * Every scope assigned to a client must exist in the admin-managed
     * scope catalog (openid/profile/email are seeded as built-in).
     */
    private void validateScopesInCatalog(Set<String> scopes) {
        List<String> unknown = scopes.stream()
                .filter(scope -> !scopeCatalogRepository.existsByName(scope))
                .sorted()
                .toList();

        if (!unknown.isEmpty()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Unknown scope(s): " + String.join(", ", unknown)
                            + " — register them first via /api/v1/admin/scopes"
            );
        }
    }

    private String generateClientSecret() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private Set<String> methodValues(RegisteredClient client) {
        return client.getClientAuthenticationMethods().stream()
                .map(ClientAuthenticationMethod::getValue)
                .collect(java.util.stream.Collectors.toSet());
    }

    private ClientAdminResponse toResponse(
            RegisteredClient client,
            String generatedClientSecret
    ) {
        return new ClientAdminResponse(
                client.getId(),
                client.getClientId(),
                client.getClientName(),
                client.getClientIdIssuedAt(),
                client.getClientSecret() != null,
                client.getClientSecretExpiresAt(),
                client.getClientAuthenticationMethods().stream()
                        .map(ClientAuthenticationMethod::getValue)
                        .collect(java.util.stream.Collectors.toSet()),
                client.getAuthorizationGrantTypes().stream()
                        .map(AuthorizationGrantType::getValue)
                        .collect(java.util.stream.Collectors.toSet()),
                List.copyOf(client.getRedirectUris()),
                List.copyOf(client.getPostLogoutRedirectUris()),
                Set.copyOf(client.getScopes()),
                client.getClientSettings().isRequireProofKey(),
                client.getClientSettings().isRequireAuthorizationConsent(),
                clientLogoService.hasLogo(client),
                generatedClientSecret
        );
    }
}
