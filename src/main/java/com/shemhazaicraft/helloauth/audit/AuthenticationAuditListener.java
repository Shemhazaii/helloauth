package com.shemhazaicraft.helloauth.audit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import com.shemhazaicraft.helloauth.user.LoginIdentifierResolver;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.stereotype.Component;

/**
 * Turns Spring Security authentication events into audit_log rows.
 *
 * Scope: interactive user logins (form login) and OAuth2 client
 * authentication failures. Bearer-token authentications on the resource
 * server (JwtAuthenticationToken) fire on EVERY admin API call and are
 * deliberately ignored — that volume belongs in access logs, not here.
 */
@Component
public class AuthenticationAuditListener {

    private static final Logger log =
            LoggerFactory.getLogger(AuthenticationAuditListener.class);

    private final AuditService auditService;
    private final LoginIdentifierResolver loginIdentifierResolver;

    public AuthenticationAuditListener(
            AuditService auditService,
            LoginIdentifierResolver loginIdentifierResolver
    ) {
        this.auditService = auditService;
        this.loginIdentifierResolver = loginIdentifierResolver;
    }

    @EventListener
    public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
        Authentication auth = event.getAuthentication();

        // Interactive user login via the form is the only "login" event.
        // Bearer auth (every admin API call), client auth (every token
        // grant), authorize-request and access-token successes are noise.
        if (!(auth instanceof UsernamePasswordAuthenticationToken)) {
            return;
        }

        auditService.record(
                AuditService.LOGIN_SUCCESS,
                AuditService.SUCCESS,
                auth.getName(),
                null,
                auth.getClass().getSimpleName()
        );
    }

    @EventListener
    public void onAuthenticationFailure(AbstractAuthenticationFailureEvent event) {
        Authentication auth = event.getAuthentication();

        boolean isClientAuth =
                auth instanceof OAuth2ClientAuthenticationToken;
        boolean isUserLogin =
                auth instanceof UsernamePasswordAuthenticationToken;

        if (!isClientAuth && !isUserLogin) {
            return; // token-endpoint grant errors etc: request-level noise
        }

        String detail = event.getException().getClass().getSimpleName();
        if (log.isDebugEnabled()) {
            log.debug("auth failure: {} for {}", detail, auth.getName());
        }

        // Failure events carry the RAW form input as the principal name.
        // LOGIN_FAILURE rows feed the lockout window and admin burst
        // alerts, so they must be keyed on the canonical username — an
        // email-addressed failure would otherwise sit in its own bucket
        // and split the per-account failure budget across identifier
        // variants (and silently dodge findByUsername(subject) checks).
        String subject = isClientAuth
                ? auth.getName()
                : loginIdentifierResolver.canonicalUsername(auth.getName());

        auditService.record(
                isClientAuth
                        ? AuditService.CLIENT_AUTH_FAILURE
                        : AuditService.LOGIN_FAILURE,
                AuditService.FAILURE,
                subject,
                isClientAuth ? auth.getName() : null,
                detail
        );
    }
}
