package com.shemhazaicraft.helloauth.security;

import com.shemhazaicraft.helloauth.audit.AuditLogRepository;
import com.shemhazaicraft.helloauth.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;

/**
 * Sliding-window lockout state derived from the audit trail.
 *
 * Attempts that were themselves rejected because the account was already
 * locked (detail = LockedException) do NOT count toward the window, so
 * hammering a locked account cannot extend the lockout forever.
 */
@Service
public class LoginLockoutService {

    /** audit detail value produced when authentication is pre-rejected by the lock. */
    public static final String LOCKED_DETAIL = "LockedException";

    private final AuditLogRepository auditLogRepository;
    private final LoginLockoutProperties properties;

    public LoginLockoutService(
            AuditLogRepository auditLogRepository,
            LoginLockoutProperties properties
    ) {
        this.auditLogRepository = auditLogRepository;
        this.properties = properties;
    }

    public boolean isLocked(String username) {
        if (!properties.enabled() || username == null || username.isBlank()) {
            return false;
        }
        Instant since = Instant.now().minus(properties.window());
        return auditLogRepository.countByEventTypeAndDetailNotAndSubjectAndOccurredAtAfter(
                AuditService.LOGIN_FAILURE, LOCKED_DETAIL, username, since)
                >= properties.maxAttempts();
    }

    public boolean isIpThrottled(String ip) {
        if (!properties.enabled() || ip == null || ip.isBlank()) {
            return false;
        }
        Instant since = Instant.now().minus(properties.ipWindow());
        return auditLogRepository.countByEventTypeAndDetailNotAndIpAndOccurredAtAfter(
                AuditService.LOGIN_FAILURE, LOCKED_DETAIL, ip, since)
                >= properties.ipMaxAttempts();
    }
}
