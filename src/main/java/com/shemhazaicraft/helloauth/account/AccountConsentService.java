package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.AccountConsentResponse;
import com.shemhazaicraft.helloauth.admin.client.ClientLogoService;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Self-service view over Spring Authorization Server's consent store.
 *
 * oauth2_authorization_consent rows are keyed by (registered_client_id,
 * principal_name) where principal_name is the USERNAME (not the user id),
 * and authorities is a comma-separated list of SCOPE_* entries.
 * Revoke deletes the consent row AND the oauth2_authorization rows for
 * the same (client, principal) so already-issued access/refresh tokens
 * stop being refreshable by that client.
 */
@Service
public class AccountConsentService {

    private final JdbcTemplate jdbcTemplate;
    private final ObjectMapper objectMapper;

    public AccountConsentService(JdbcTemplate jdbcTemplate, ObjectMapper objectMapper) {
        this.jdbcTemplate = jdbcTemplate;
        this.objectMapper = objectMapper;
    }

    public List<AccountConsentResponse> listConsents(String username) {
        List<Map<String, Object>> rows = jdbcTemplate.queryForList("""
                SELECT r.client_id, r.client_name, c.authorities, r.client_settings
                FROM oauth2_authorization_consent c
                JOIN oauth2_registered_client r ON r.id = c.registered_client_id
                WHERE c.principal_name = ?
                ORDER BY r.client_name
                """, username);

        List<AccountConsentResponse> result = new ArrayList<>();

        for (Map<String, Object> row : rows) {
            List<String> scopes = Arrays.stream(String.valueOf(row.get("authorities")).split(","))
                    .map(String::trim)
                    .filter(s -> s.startsWith("SCOPE_"))
                    .map(s -> s.substring("SCOPE_".length()))
                    .toList();

            result.add(new AccountConsentResponse(
                    (String) row.get("client_id"),
                    row.get("client_name") != null ? (String) row.get("client_name") : (String) row.get("client_id"),
                    scopes,
                    hasLogo((String) row.get("client_settings"))
            ));
        }

        return result;
    }

    @Transactional
    public void revokeConsent(String username, String clientId) {
        List<String> ids = jdbcTemplate.queryForList(
                "SELECT id FROM oauth2_registered_client WHERE client_id = ?",
                String.class,
                clientId
        );

        if (ids.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Client not found");
        }

        String internalId = ids.get(0);

        int consents = jdbcTemplate.update(
                "DELETE FROM oauth2_authorization_consent WHERE principal_name = ? AND registered_client_id = ?",
                username, internalId
        );

        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE principal_name = ? AND registered_client_id = ?",
                username, internalId
        );

        if (consents == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No consent found for this client");
        }
    }

    private boolean hasLogo(String clientSettingsJson) {
        if (clientSettingsJson == null || clientSettingsJson.isBlank()) {
            return false;
        }

        try {
            var settings = objectMapper.readTree(clientSettingsJson);
            var value = settings.get(ClientLogoService.LOGO_KEY_SETTING);
            return value != null && !value.asString().isBlank();
        } catch (RuntimeException e) {
            return false;
        }
    }
}
