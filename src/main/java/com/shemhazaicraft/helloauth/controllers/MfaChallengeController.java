package com.shemhazaicraft.helloauth.controllers;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Mirrors LoginController for the MFA challenge step: GET /mfa carries the
 * failure marker through to the web /mfa page (?error=invalid).
 */
@Controller
public class MfaChallengeController {

    private final String webMfaUrl;

    public MfaChallengeController(
            @Value("${helloauth.web-mfa-url:http://localhost:3000/mfa}")
            String webMfaUrl
    ) {
        this.webMfaUrl = webMfaUrl;
    }

    @GetMapping("/mfa")
    public String mfa(@RequestParam(name = "error", required = false) String error) {
        if (error == null || error.isBlank()) {
            return "redirect:" + webMfaUrl;
        }
        return "redirect:" + webMfaUrl + "?error=" + error;
    }
}
