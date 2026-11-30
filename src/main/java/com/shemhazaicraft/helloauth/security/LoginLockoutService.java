package com.shemhazaicraft.helloauth.security;

import com.shemhazaicraft.helloauth.audit.AuditLogRepository;
import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.user.UserRepository;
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
    private final UserRepository userRepository;
    private final LoginLockoutProperties properties;
    private final AuditService auditService;

    public LoginLockoutService(
            AuditLogRepository auditLogRepository,
            UserRepository userRepository,
            LoginLockoutProperties properties,
            AuditService auditService
    ) {
        this.auditLogRepository = auditLogRepository;
        this.userRepository = userRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    public boolean isLocked(String username) {
        if (!properties.enabled() || username == null || username.isBlank()) {
            return false;
        }
        Instant since = Instant.now().minus(properties.window());
        long failures = auditLogRepository.countByEventTypeAndDetailNotAndSubjectAndOccurredAtAfter(
                AuditService.LOGIN_FAILURE, LOCKED_DETAIL, username, since);
        boolean locked = failures >= properties.maxAttempts();

        // Fire admin burst alert once per lock event (when failures cross threshold)
        if (locked && failures == properties.maxAttempts()) {
            // Check if user has ROLE_ADMIN
            userRepository.findByUsername(username).ifPresent(user -> {
                boolean isAdmin = user.getRoles().stream()
                        .anyMatch(r -> "ADMIN".equals(r.getName()));
                if (isAdmin) {
                    auditService.record(
                            AuditService.ADMIN_LOGIN_FAILURE_BURST,
                            AuditService.FAILURE,
                            username,
                            null,
                            "Admin login failure threshold reached (" + failures + " failures in " + properties.window() + ")"
                    );
                }
            });
        }

        return locked;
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
