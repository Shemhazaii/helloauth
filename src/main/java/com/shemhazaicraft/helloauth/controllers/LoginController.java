package com.shemhazaicraft.helloauth.controllers;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class LoginController {

    private final String webLoginUrl;

    public LoginController(
            @Value("${helloauth.web-login-url:http://localhost:3000/login}")
            String webLoginUrl
    ) {
        this.webLoginUrl = webLoginUrl;
    }

    /**
     * Root of the issuer host: humans land here (machines use /.well-known).
     * Bounce to the web login page so the host has a real front door.
     */
    @GetMapping("/")
    public String root() {
        return "redirect:" + webLoginUrl;
    }

    /**
     * Bounces unauthenticated visitors to the web login page, carrying the
     * failure marker through so the page can show the right message
     * (?error / ?error=locked / ?error=too_many_requests).
     */
    @GetMapping("/login")
    public String login(@RequestParam(name = "error", required = false) String error) {
        if (error == null) {
            return "redirect:" + webLoginUrl;
        }
        return error.isBlank()
                ? "redirect:" + webLoginUrl + "?error"
                : "redirect:" + webLoginUrl + "?error=" + error;
    }
}
