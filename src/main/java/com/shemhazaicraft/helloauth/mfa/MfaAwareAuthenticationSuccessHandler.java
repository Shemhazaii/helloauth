package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.configs.MfaProperties;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.time.Instant;

/**
 * Wraps form-login success: users with MFA enrolled are downgraded to a
 * "pending challenge" state (session attribute + cleared SecurityContext)
 * and bounced to the web /mfa page. Everyone else proceeds normally,
 * including trusted devices holding a valid remember cookie.
 */
@Component
public class MfaAwareAuthenticationSuccessHandler implements AuthenticationSuccessHandler {

    private final SavedRequestAwareAuthenticationSuccessHandler delegate =
            new SavedRequestAwareAuthenticationSuccessHandler();

    private final UserRepository userRepository;
    private final MfaProperties properties;
    private final TrustedDeviceCookieService trustedCookies;
    private final TrustedDeviceService trustedDevices;
    private final MfaPushService pushService;
    private final MfaDeviceRepository deviceRepository;
    private final AuditService auditService;
    private final String webMfaUrl;

    public MfaAwareAuthenticationSuccessHandler(
            UserRepository userRepository,
            MfaProperties properties,
            TrustedDeviceCookieService trustedCookies,
            TrustedDeviceService trustedDevices,
            MfaPushService pushService,
            MfaDeviceRepository deviceRepository,
            AuditService auditService,
            @Value("${helloauth.web-mfa-url:http://localhost:3000/mfa}") String webMfaUrl,
            @Value("${helloauth.web-home-url:/}") String webHomeUrl
    ) {
        this.userRepository = userRepository;
        this.properties = properties;
        this.trustedCookies = trustedCookies;
        this.trustedDevices = trustedDevices;
        this.pushService = pushService;
        this.deviceRepository = deviceRepository;
        this.auditService = auditService;
        this.webMfaUrl = webMfaUrl;
        // Direct sign-ins from the hosted /login page have no saved OAuth
        // request, so the delegate would land on "/" at the auth-server
        // origin — a Whitelabel 404. Send them to the account center,
        // which completes silently against the fresh session.
        delegate.setDefaultTargetUrl(webHomeUrl);
    }

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication
    ) throws IOException, jakarta.servlet.ServletException {
        if (!properties.enabled()) {
            delegate.onAuthenticationSuccess(request, response, authentication);
            return;
        }

        User user = userRepository.findByUsername(authentication.getName()).orElse(null);
        // A second factor is required when the user enrolled TOTP or
        // paired an authenticator phone. Device-only users get a
        // push-approval challenge instead of a code form.
        if (user == null
                || (!user.isMfaEnabled()
                        && !deviceRepository.existsByUserAndRevokedAtIsNull(user))) {
            delegate.onAuthenticationSuccess(request, response, authentication);
            return;
        }

        String cookieValue = readCookie(request, properties.cookieName());
        boolean trusted = properties.rememberDeviceEnabled()
                && trustedCookies.parse(cookieValue, authentication.getName())
                        .map(deviceId -> trustedDevices.isTrusted(
                                authentication.getName(), deviceId))
                        .orElse(false);
        if (trusted) {
            auditService.record(
                    AuditService.MFA_SKIPPED_TRUSTED,
                    AuditService.SUCCESS,
                    authentication.getName(),
                    null,
                    "MFA skipped: server-side trusted device accepted"
            );
            delegate.onAuthenticationSuccess(request, response, authentication);
            return;
        }

        HttpSession session = request.getSession();
        session.setAttribute(
                MfaAuthenticationFilter.PENDING_ATTR,
                new PendingMfa(user.getUsername(), Instant.now(), 0)
        );
        // Offer the push-approval path alongside the TOTP form: the
        // authenticator app polls for this challenge and the /mfa page
        // auto-submits once it is approved. Failure here must never block
        // the code path, so it is best-effort.
        try {
            pushService.createChallenge(
                    user, session.getId(), request.getRemoteAddr(),
                    request.getHeader("User-Agent"));
        } catch (RuntimeException ex) {
            // Logged inside the sender/service; TOTP form still works.
        }
        // Downgrade: this session is not authenticated until the code passes.
        SecurityContextHolder.clearContext();
        session.removeAttribute(
                "SPRING_SECURITY_CONTEXT"
        );

        response.sendRedirect(webMfaUrl);
    }

    private String readCookie(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        for (Cookie cookie : cookies) {
            if (name.equals(cookie.getName())) {
                return cookie.getValue();
            }
        }
        return null;
    }
}
