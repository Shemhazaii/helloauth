package com.shemhazaicraft.helloauth.controllers;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.util.Map;

/**
 * Lets the login portal (helloauth-web) render an "already signed in"
 * splash instead of a dead-end template. Exposes only the display name
 * of the current browser session at the authorization server — nothing
 * else, and nothing when there is no session.
 */
@RestController
@RequestMapping("/api/v1/public/session")
public class PublicSessionController {

    @GetMapping
    public Map<String, Object> session(HttpServletRequest request) {
        Principal principal = request.getUserPrincipal();
        if (principal == null) {
            return Map.of("authenticated", false);
        }
        return Map.of(
                "authenticated", true,
                "username", principal.getName()
        );
    }
}
