package com.shemhazaicraft.helloauth.session;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.sql.Timestamp;

/**
 * Wraps the JDBC authorization store to remember WHERE each interactive
 * session started: the User-Agent and IP seen when the authorization code
 * was first issued (that save happens inside the user's browser hitting
 * /oauth2/authorize; later saves for the same grant come from the
 * client's backend and must not overwrite it).
 */
public class SessionRecordingAuthorizationService implements OAuth2AuthorizationService {

    private final OAuth2AuthorizationService delegate;
    private final JdbcTemplate jdbcTemplate;

    public SessionRecordingAuthorizationService(
            OAuth2AuthorizationService delegate,
            JdbcTemplate jdbcTemplate
    ) {
        this.delegate = delegate;
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        delegate.save(authorization);
        recordDeviceQuietly(authorization);
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        delegate.remove(authorization);
        jdbcTemplate.update(
                "DELETE FROM oauth_session_device WHERE authorization_id = ?",
                authorization.getId());
    }

    @Override
    public OAuth2Authorization findById(String id) {
        return delegate.findById(id);
    }

    @Override
    public OAuth2Authorization findByToken(
            String token,
            OAuth2TokenType tokenType
    ) {
        return delegate.findByToken(token, tokenType);
    }

    private void recordDeviceQuietly(OAuth2Authorization authorization) {
        if (authorization.getAuthorizationGrantType().getValue()
                .equals("client_credentials")) {
            return; // no interactive session to describe
        }

        OAuth2Authorization.Token<OAuth2AuthorizationCode> code =
                authorization.getToken(OAuth2AuthorizationCode.class);

        if (code == null) {
            return; // not the interactive authorize save
        }

        if (!(RequestContextHolder.getRequestAttributes()
                instanceof ServletRequestAttributes attrs)) {
            return;
        }

        try {
            HttpServletRequest request = attrs.getRequest();
            String userAgent = truncate(request.getHeader("User-Agent"), 300);
            String ip = clientIp(request);

            jdbcTemplate.update(
                    """
                    INSERT INTO oauth_session_device
                        (authorization_id, registered_client_id, subject,
                         user_agent, ip, started_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (authorization_id) DO NOTHING
                    """,
                    authorization.getId(),
                    authorization.getRegisteredClientId(),
                    authorization.getPrincipalName(),
                    userAgent,
                    ip,
                    Timestamp.from(code.getToken().getIssuedAt()));
        } catch (RuntimeException ex) {
            // Device capture is best-effort; never break the auth flow.
            System.err.println("session device capture failed for "
                    + authorization.getId() + ": " + ex.getMessage());
        }
    }

    private static String clientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return truncate(xff.split(",")[0].trim(), 64);
        }
        return truncate(request.getRemoteAddr(), 64);
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
