package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.AccountSessionResponse;
import com.shemhazaicraft.helloauth.audit.AuditService;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;

/**
 * Self-service view over live sessions. One oauth2_authorization row = one
 * session granted to one client; it is considered live while its access
 * or refresh token has not expired. Revoking deletes that row directly,
 * which kills every token minted from it (NextAuth-style clients notice
 * on their next refresh attempt).
 *
 * Device/IP come from oauth_session_device, captured by
 * SessionRecordingAuthorizationService at authorize time.
 */
@Service
public class AccountSessionsService {

    private static final String ACTIVE_CLAUSE = """
            (a.access_token_value is not null
              and a.access_token_expires_at > CURRENT_TIMESTAMP)
              or (a.refresh_token_value is not null
              and a.refresh_token_expires_at > CURRENT_TIMESTAMP)
            """;

    private final JdbcTemplate jdbcTemplate;
    private final AuditService auditService;

    public AccountSessionsService(
            JdbcTemplate jdbcTemplate,
            AuditService auditService
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<AccountSessionResponse> listSessions(
            String username,
            List<String> audience
    ) {
        String sql = """
                select a.id,
                       r.client_id,
                       coalesce(r.client_name, r.client_id) as client_name,
                       coalesce(d.started_at,
                                a.authorization_code_issued_at) as started_at,
                       greatest(a.access_token_issued_at,
                                a.refresh_token_issued_at) as last_activity_at,
                       greatest(a.access_token_expires_at,
                                a.refresh_token_expires_at) as expires_at,
                       d.user_agent,
                       d.ip
                from oauth2_authorization a
                join oauth2_registered_client r
                  on r.id = a.registered_client_id
                left join oauth_session_device d
                  on d.authorization_id = a.id
                where a.principal_name = ?
                  and (
                """
                + ACTIVE_CLAUSE
                + """
                )
                order by started_at desc nulls last
                """;

        return jdbcTemplate.query(
                sql,
                (rs, rowNum) -> {
                    String clientId = rs.getString("client_id");
                    return new AccountSessionResponse(
                            rs.getString("id"),
                            clientId,
                            rs.getString("client_name"),
                            toInstant(rs.getTimestamp("started_at")),
                            toInstant(rs.getTimestamp("last_activity_at")),
                            toInstant(rs.getTimestamp("expires_at")),
                            rs.getString("user_agent"),
                            rs.getString("ip"),
                            audience != null && audience.contains(clientId));
                },
                username);
    }

    @Transactional
    public void revokeSession(String username, String sessionId) {
        List<String> clientIds = jdbcTemplate.queryForList(
                """
                select r.client_id
                from oauth2_authorization a
                join oauth2_registered_client r
                  on r.id = a.registered_client_id
                where a.id = ? and a.principal_name = ?
                """,
                String.class,
                sessionId,
                username
        );

        if (clientIds.isEmpty()) {
            throw new ResponseStatusException(
                    HttpStatus.NOT_FOUND, "Session not found");
        }

        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE id = ?", sessionId);
        jdbcTemplate.update(
                "DELETE FROM oauth_session_device WHERE authorization_id = ?",
                sessionId);

        auditService.record(
                AuditService.SESSION_REVOKED,
                AuditService.SUCCESS,
                username,
                clientIds.get(0),
                "session " + sessionId
        );
    }

    @Transactional
    public int revokeAllSessions(String username) {
        int deleted = jdbcTemplate.update(
                "DELETE FROM oauth_session_device WHERE authorization_id IN ("
                        + "SELECT id FROM oauth2_authorization WHERE principal_name = ? AND ("
                        + ACTIVE_CLAUSE + "))",
                username);
        int authorizations = jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE principal_name = ? AND ("
                        + ACTIVE_CLAUSE + ")",
                username);
        if (authorizations > 0) {
            auditService.record(
                    AuditService.SESSION_REVOKED,
                    AuditService.SUCCESS,
                    username,
                    null,
                    "all active sessions revoked (" + authorizations + " authorizations, "
                            + deleted + " device rows)");
        }
        return authorizations;
    }

    private static Instant toInstant(Timestamp ts) {
        return ts == null ? null : ts.toInstant();
    }
}
