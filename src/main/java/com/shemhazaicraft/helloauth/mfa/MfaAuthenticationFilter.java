package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.configs.MfaProperties;
import com.shemhazaicraft.helloauth.user.UserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;

/**
 * Second step of the two-step login: consumes POST /mfa while the session
 * carries a pending challenge marker (installed by
 * MfaAwareAuthenticationSuccessHandler after the password step).
 */
public class MfaAuthenticationFilter extends AbstractAuthenticationProcessingFilter {

    public static final String PENDING_ATTR = "helloauth.mfa.pending";
    private static final Duration CHALLENGE_TTL = Duration.ofMinutes(10);

    private final MfaProperties properties;
    private final AuditService auditService;
    private final TrustedDeviceCookieService trustedCookies;
    private final TrustedDeviceService trustedDevices;
    private final UserRepository userRepository;

    public MfaAuthenticationFilter(
            AuthenticationManager authenticationManager,
            MfaProperties properties,
            AuditService auditService,
            TrustedDeviceCookieService trustedCookies,
            TrustedDeviceService trustedDevices,
            UserRepository userRepository
    ) {
        super(PathPatternRequestMatcher.pathPattern(
                org.springframework.http.HttpMethod.POST, "/mfa"));
        setAuthenticationManager(authenticationManager);
        this.properties = properties;
        this.auditService = auditService;
        this.trustedCookies = trustedCookies;
        this.trustedDevices = trustedDevices;
        this.userRepository = userRepository;
    }

    @Override
    public Authentication attemptAuthentication(
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        HttpSession session = request.getSession(false);
        PendingMfa pending = session == null ? null : (PendingMfa) session.getAttribute(PENDING_ATTR);

        if (pending == null || pending.requestedAt().plus(CHALLENGE_TTL).isBefore(Instant.now())) {
            if (session != null && pending != null) {
                session.removeAttribute(PENDING_ATTR);
            }
            throw new MfaChallengeExpiredException("No pending MFA challenge");
        }

        String code = request.getParameter("code");
        MfaAuthenticationToken token =
                MfaAuthenticationToken.unauthenticated(pending.username(), code == null ? "" : code);
        token.setPushChallengeId(request.getParameter("pushChallengeId"));
        token.setRememberDevice("on".equals(request.getParameter("remember")));
        // Must set details: ProviderManager copies them onto the result, and
        // JwtGenerator requires WebAuthenticationDetails (which carries
        // authenticationTime) on the session principal when later token
        // grants sign JWTs. Without this, POST /oauth2/token 500s with
        // "authenticationTime cannot be null".
        token.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
        return getAuthenticationManager().authenticate(token);
    }

    @Override
    protected void successfulAuthentication(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain,
            Authentication authentication
    ) throws IOException, jakarta.servlet.ServletException {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.removeAttribute(PENDING_ATTR);
        }

        MfaAuthenticationToken token = (MfaAuthenticationToken) authentication;

        if (token.isRecoveryUsed()) {
            auditService.record(
                    AuditService.MFA_RECOVERY_USED,
                    AuditService.SUCCESS,
                    token.getUsername(),
                    null,
                    "Recovery code used for MFA challenge"
            );
        }
        if (properties.rememberDeviceEnabled() && token.isRememberDevice()) {
            TrustedDeviceCookieService.Issued issued = trustedCookies.issue(token.getUsername());
            userRepository.findByUsername(token.getUsername()).ifPresent(user ->
                    trustedDevices.register(user, issued.deviceId(),
                            request.getHeader(HttpHeaders.USER_AGENT),
                            request.getRemoteAddr()));
            response.addHeader(HttpHeaders.SET_COOKIE, issued.cookie().toString());
        }

        // Persist a standard UsernamePasswordAuthenticationToken, NOT the
        // custom MfaAuthenticationToken: SAS serializes the session's
        // SecurityContext into oauth2_authorization.attributes, and its
        // Jackson mapper cannot deserialize custom token classes during
        // the token-endpoint lookup (NextAuth then sees a broken exchange).
        UsernamePasswordAuthenticationToken classic = new UsernamePasswordAuthenticationToken(
                token.getPrincipal(), null, token.getAuthorities());
        classic.setDetails(token.getDetails());
        super.successfulAuthentication(request, response, chain, classic);
    }

    @Override
    protected void unsuccessfulAuthentication(
            HttpServletRequest request,
            HttpServletResponse response,
            org.springframework.security.core.AuthenticationException failed
    ) throws IOException {
        HttpSession session = request.getSession(false);
        PendingMfa pending = session == null ? null : (PendingMfa) session.getAttribute(PENDING_ATTR);

        if (pending == null || failed instanceof MfaChallengeExpiredException) {
            if (session != null) {
                session.removeAttribute(PENDING_ATTR);
            }
            response.sendRedirect("/login?error");
            return;
        }

        int failures = pending.failures() + 1;
        auditService.record(
                AuditService.MFA_FAILURE,
                AuditService.FAILURE,
                pending.username(),
                null,
                failed.getMessage()
        );

        if (failures >= properties.maxCodeAttempts()) {
            session.removeAttribute(PENDING_ATTR);
            auditService.record(
                    AuditService.MFA_FAILURE,
                    AuditService.FAILURE,
                    pending.username(),
                    null,
                    "MFA challenge abandoned after " + failures + " invalid codes"
            );
            response.sendRedirect("/login?error=mfa_locked");
        } else {
            session.setAttribute(PENDING_ATTR,
                    new PendingMfa(pending.username(), pending.requestedAt(), failures));
            response.sendRedirect("/mfa?error=invalid");
        }
    }
}
