package com.shemhazaicraft.helloauth.controllers;

import com.shemhazaicraft.helloauth.audit.AuditService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;

/**
 * Federated sign-out: invalidates the authorization-server session and
 * redirects back to a first-party origin (account center or web login).
 * The SAS /connect/logout endpoint does not accept session-less calls in
 * this setup, so this is the reliable path used by the account-center
 * sign-out and the web landing page. RP-side cookies (NextAuth) are
 * cleared by the caller before redirecting here.
 */
@RestController
public class FederatedLogoutController {

    private final AuditService auditService;
    private final String webBaseUrl;
    private final String accountCenterUrl;

    public FederatedLogoutController(
            AuditService auditService,
            @Value("${helloauth.web-base-url:http://localhost:3000}") String webBaseUrl,
            @Value("${helloauth.account-center-url:http://localhost:3001}") String accountCenterUrl
    ) {
        this.auditService = auditService;
        this.webBaseUrl = webBaseUrl;
        this.accountCenterUrl = accountCenterUrl;
    }

    @GetMapping("/logout-federated")
    public void logout(
            @RequestParam(required = false) String post_logout_redirect_uri,
            HttpServletRequest request,
            HttpServletResponse response
    ) throws IOException {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.isAuthenticated()
                && !"anonymousUser".equals(auth.getPrincipal())) {
            auditService.record(
                    AuditService.LOGOUT, AuditService.SUCCESS,
                    auth.getName(), null, "federated sign-out");
        }
        SecurityContextHolder.clearContext();
        if (request.getSession(false) != null) {
            request.getSession(false).invalidate();
        }
        response.sendRedirect(resolveTarget(post_logout_redirect_uri));
    }

    private String resolveTarget(String candidate) {
        if (candidate != null && !candidate.isBlank()) {
            try {
                URI uri = new URI(candidate);
                String base = uri.getScheme() + "://" + uri.getAuthority();
                if (base.equals(webBaseUrl) || base.equals(accountCenterUrl)) {
                    return candidate;
                }
            } catch (URISyntaxException ignored) {
                // fall through to the safe default
            }
        }
        return webBaseUrl + "/login";
    }
}
