package com.shemhazaicraft.helloauth.mfa;

import jakarta.servlet.http.HttpSession;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Session-scoped poll for the hosted /mfa page: reports the latest
 * challenge bound to this browser session so the page can auto-submit
 * once the app approves. No JWT — the session itself is the binding.
 * Permit-all in SecurityConfig alongside /mfa.
 */
@RestController
@RequestMapping("/mfa")
public class MfaWebStatusController {

    private final MfaPushService pushService;

    public MfaWebStatusController(MfaPushService pushService) {
        this.pushService = pushService;
    }

    @GetMapping("/status")
    public Map<String, Object> sessionStatus(HttpSession session) {
        MfaPushChallenge latest = pushService.latestForSession(session.getId());
        if (latest == null) {
            return Map.of("pending", false, "challengeId", (String) null);
        }
        return Map.of(
                "pending", true,
                "challengeId", latest.getId().toString(),
                "status", latest.getStatus(),
                "expiresAt", latest.getExpiresAt().toString());
    }
}
