package com.shemhazaicraft.helloauth.session;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;

/**
 * Refresh-race tolerance for rotating single-use refresh tokens
 * (TokenSettings.reuseRefreshTokens(false)).
 *
 * With rotation, a refresh token is valid exactly once. Browser stacks
 * (multi-tab NextAuth, SSR+client races) emit duplicate refreshes routinely:
 * the winner rotates, the loser's copy is now dead, and every later refresh
 * from that copy returns invalid_grant until the client force-re-logs-in —
 * the "session gosong" failure mode. This service journals each rotation
 * (old token value -> authorization id); re-presenting a journaled token
 * within {@code helloauth.tokens.refresh-reuse-grace} resolves to the same
 * authorization and rotates it again (ladder), so both race participants keep
 * working sessions. Reuse OUTSIDE the window behaves exactly as before:
 * the token is not found and the grant fails invalid_grant.
 *
 * The provider contract relied on (verified against SAS 7.1.1
 * OAuth2RefreshTokenAuthenticationProvider) is that findByToken is the ONLY
 * token-value validation for the refresh grant — the presented value is not
 * re-compared afterwards.
 */
public class RefreshRaceToleranceAuthorizationService implements OAuth2AuthorizationService {

    private final OAuth2AuthorizationService delegate;
    private final JdbcTemplate jdbcTemplate;
    private final Duration grace;

    public RefreshRaceToleranceAuthorizationService(
            OAuth2AuthorizationService delegate,
            JdbcTemplate jdbcTemplate,
            Duration grace
    ) {
        this.delegate = delegate;
        this.jdbcTemplate = jdbcTemplate;
        this.grace = grace == null ? Duration.ZERO : grace;
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        OAuth2Authorization before = null;
        if (grace.isPositive() && authorization.getRefreshToken() != null) {
            before = delegate.findById(authorization.getId());
        }
        delegate.save(authorization);
        if (before == null
                || before.getRefreshToken() == null
                || authorization.getRefreshToken() == null) {
            return;
        }
        String consumed = before.getRefreshToken().getToken().getTokenValue();
        String issued = authorization.getRefreshToken().getToken().getTokenValue();
        if (!consumed.equals(issued)) {
            jdbcTemplate.update(
                    """
                    INSERT INTO refresh_reuse_journal (token_value, authorization_id, consumed_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT (token_value) DO UPDATE
                        SET authorization_id = EXCLUDED.authorization_id,
                            consumed_at      = EXCLUDED.consumed_at
                    """,
                    consumed, authorization.getId(), Timestamp.from(Instant.now()));
        }
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        delegate.remove(authorization);
        jdbcTemplate.update(
                "DELETE FROM refresh_reuse_journal WHERE authorization_id = ?",
                authorization.getId());
    }

    @Override
    public OAuth2Authorization findById(String id) {
        return delegate.findById(id);
    }

    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        OAuth2Authorization found = delegate.findByToken(token, tokenType);
        if (found != null || grace.isZero() || !isRefreshLookup(tokenType)) {
            return found;
        }
        return replayConsumedRefreshToken(token);
    }

    private static boolean isRefreshLookup(OAuth2TokenType tokenType) {
        // REFRESH_TOKEN grant passes REFRESH_TOKEN; revocation may pass the concrete
        // type — only the refresh-token lookup participates in the replay.
        return OAuth2TokenType.REFRESH_TOKEN.equals(tokenType);
    }

    private OAuth2Authorization replayConsumedRefreshToken(String token) {
        try {
            var rows = jdbcTemplate.query(
                    "SELECT authorization_id, consumed_at FROM refresh_reuse_journal WHERE token_value = ?",
                    (rs, i) -> new Object[]{rs.getString(1), rs.getTimestamp(2).toInstant()},
                    token);
            if (rows.isEmpty()) {
                return null;
            }
            String authorizationId = (String) rows.get(0)[0];
            Instant consumedAt = (Instant) rows.get(0)[1];
            if (consumedAt.isBefore(Instant.now().minus(grace))) {
                // Outside the race window: behave like plain single-use rotation.
                jdbcTemplate.update("DELETE FROM refresh_reuse_journal WHERE token_value = ?", token);
                return null;
            }
            return delegate.findById(authorizationId);
        } catch (RuntimeException ex) {
            // Tolerance is best-effort; never let journal trouble break the grant path.
            System.err.println("refresh reuse journal lookup failed: " + ex.getMessage());
            return null;
        }
    }
}
