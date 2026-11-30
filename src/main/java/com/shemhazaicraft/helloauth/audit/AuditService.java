package com.shemhazaicraft.helloauth.audit;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;

/**
 * Single write path for the audit trail. Never throws: auditing must not
 * break the request it is describing.
 */
@Service
public class AuditService {

    // Authentication events
    public static final String LOGIN_SUCCESS = "LOGIN_SUCCESS";
    public static final String LOGIN_FAILURE = "LOGIN_FAILURE";
    public static final String CLIENT_AUTH_FAILURE = "CLIENT_AUTH_FAILURE";
    public static final String LOGIN_THROTTLED = "LOGIN_THROTTLED";
    public static final String PASSWORD_CHANGE = "PASSWORD_CHANGE";
    public static final String PASSWORD_RESET_REQUESTED = "PASSWORD_RESET_REQUESTED";
    public static final String PASSWORD_RESET = "PASSWORD_RESET";
    public static final String USER_INVITED = "USER_INVITED";
    public static final String SESSION_REVOKED = "SESSION_REVOKED";

    // Admin actions
    public static final String USER_CREATED = "USER_CREATED";
    public static final String USER_UPDATED = "USER_UPDATED";
    public static final String CLIENT_CREATED = "CLIENT_CREATED";
    public static final String CLIENT_UPDATED = "CLIENT_UPDATED";
    public static final String CLIENT_DELETED = "CLIENT_DELETED";

    public static final String SUCCESS = "SUCCESS";
    public static final String FAILURE = "FAILURE";

    private static final int DETAIL_MAX = 1000;

    private final AuditLogRepository auditLogRepository;

    public AuditService(AuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    public void record(
            String eventType,
            String outcome,
            String subject,
            String clientId,
            String detail
    ) {
        record(eventType, outcome, subject, clientId, currentActor(), currentIp(), detail);
    }

    public void record(
            String eventType,
            String outcome,
            String subject,
            String clientId,
            String actor,
            String ip,
            String detail
    ) {
        try {
            AuditLogEntry entry = new AuditLogEntry();
            entry.setOccurredAt(Instant.now());
            entry.setEventType(eventType);
            entry.setOutcome(outcome);
            entry.setSubject(truncate(subject, 255));
            entry.setClientId(truncate(clientId, 100));
            entry.setActor(truncate(actor, 255));
            entry.setIp(truncate(ip, 64));
            entry.setUserAgent(truncate(currentAgent(), 300));
            entry.setDetail(truncate(detail, DETAIL_MAX));
            auditLogRepository.save(entry);
        } catch (RuntimeException ex) {
            // Auditing is best-effort; a broken audit write must not fail login/admin flows.
            System.err.println("audit write failed for " + eventType + ": " + ex.getMessage());
        }
    }

    /** Username of the currently authenticated principal, or null. */
    public String currentActor() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            return null;
        }
        if (auth instanceof AnonymousAuthenticationToken) {
            // Public endpoints (e.g. forgot-password): no real actor.
            return null;
        }
        if (auth instanceof JwtAuthenticationToken jwtAuth) {
            String username = jwtAuth.getToken().getClaimAsString("username");
            return username != null ? username : jwtAuth.getToken().getSubject();
        }
        return auth.getName();
    }

    /** Best-effort User-Agent of the current request, or null outside HTTP. */
    public String currentAgent() {
        if (!(RequestContextHolder.getRequestAttributes()
                instanceof ServletRequestAttributes attrs)) {
            return null;
        }
        return attrs.getRequest().getHeader("User-Agent");
    }

    /** Best-effort client IP, honoring a single X-Forwarded-For hop. */
    public String currentIp() {
        if (!(RequestContextHolder.getRequestAttributes()
                instanceof ServletRequestAttributes attrs)) {
            return null;
        }
        HttpServletRequest request = attrs.getRequest();
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }
}
