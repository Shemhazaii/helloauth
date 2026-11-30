package com.shemhazaicraft.helloauth.security;

import com.shemhazaicraft.helloauth.audit.AuditService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Per-IP login throttle. Runs before Spring Security's form-login filter:
 * once an IP has burned ipMaxAttempts login failures inside ipWindow,
 * further POST /login requests never reach credential checking and are
 * bounced with error=too_many_requests.
 *
 * Each blocked attempt is recorded as LOGIN_THROTTLED (a distinct event
 * type, so blocked attempts cannot feed the throttle counter itself).
 */
@Component
public class LoginThrottleFilter extends OncePerRequestFilter {

    public static final String ERROR_PARAM = "too_many_requests";

    private final LoginLockoutService lockoutService;
    private final AuditService auditService;

    public LoginThrottleFilter(
            LoginLockoutService lockoutService,
            AuditService auditService
    ) {
        this.lockoutService = lockoutService;
        this.auditService = auditService;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        boolean isLoginAttempt = "POST".equalsIgnoreCase(request.getMethod())
                && "/login".equals(request.getRequestURI());

        if (!isLoginAttempt) {
            filterChain.doFilter(request, response);
            return;
        }

        String ip = auditService.currentIp();
        if (lockoutService.isIpThrottled(ip)) {
            auditService.record(
                    AuditService.LOGIN_THROTTLED,
                    AuditService.FAILURE,
                    request.getParameter("username"),
                    null,
                    "IP login attempts exceeded for window"
            );
            response.sendRedirect("/login?error=" + ERROR_PARAM);
            return;
        }

        filterChain.doFilter(request, response);
    }
}
