package com.shemhazaicraft.helloauth.session;

import org.springframework.boot.session.autoconfigure.DefaultCookieSerializerCustomizer;
import org.springframework.boot.web.server.Cookie;
import org.springframework.boot.web.server.autoconfigure.ServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Spring Boot 4 no longer maps server.servlet.session.cookie.* onto
 * spring-session's DefaultCookieSerializer (Boot 3 did it internally; the
 * cookie group was dropped from SessionProperties in Boot 4). Without this
 * bridge the SSO session cookie would silently revert to spring-session's
 * literal default name "SESSION", breaking the JSESSIONID contract the rest
 * of the ecosystem (docs, E2E recipes, client expectations) relies on, and
 * the 30-day max-age policy would not reach the wire at all.
 *
 * Secure/HttpOnly stay spring-session defaults unless explicitly set:
 * DefaultCookieSerializer follows request.isSecure() when useSecureCookie is
 * null, which gives HTTPS-locked cookies in prod and working cookies for the
 * http://localhost dev loop.
 */
@Configuration
public class SessionCookieConfiguration {

    @Bean
    DefaultCookieSerializerCustomizer serverSessionCookieCustomizer(ServerProperties server) {
        Cookie cookie = server.getServlet().getSession().getCookie();
        return serializer -> {
            if (cookie.getName() != null) {
                serializer.setCookieName(cookie.getName());
            }
            if (cookie.getPath() != null) {
                serializer.setCookiePath(cookie.getPath());
            }
            if (cookie.getDomain() != null) {
                serializer.setDomainName(cookie.getDomain());
            }
            if (cookie.getMaxAge() != null) {
                serializer.setCookieMaxAge((int) cookie.getMaxAge().getSeconds());
            }
            if (cookie.getSecure() != null) {
                serializer.setUseSecureCookie(cookie.getSecure());
            }
            if (cookie.getHttpOnly() != null) {
                serializer.setUseHttpOnlyCookie(cookie.getHttpOnly());
            }
            if (cookie.getSameSite() != null) {
                serializer.setSameSite(cookie.getSameSite().name());
            }
            if (Boolean.TRUE.equals(cookie.getPartitioned())) {
                serializer.setPartitioned(true);
            }
        };
    }
}
