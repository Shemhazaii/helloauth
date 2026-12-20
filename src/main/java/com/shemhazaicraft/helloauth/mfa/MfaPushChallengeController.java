package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.account.AccountPrincipalResolver;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

/**
 * Push-approval challenges. The authenticator app polls
 * {@code GET /pending} and decides via {@code POST /{id}/approve|deny}
 * with its per-device secret. The browser /mfa page polls
 * {@code GET /mfa/status} (session-scoped, no JWT) for the decision.
 */
@RestController
@RequestMapping("/api/v1/mfa/push-challenges")
public class MfaPushChallengeController {

    private final MfaPushService pushService;
    private final AccountPrincipalResolver principalResolver;

    public MfaPushChallengeController(MfaPushService pushService,
                                      AccountPrincipalResolver principalResolver) {
        this.pushService = pushService;
        this.principalResolver = principalResolver;
    }

    public record PendingResponse(UUID id, String ipAddress, String userAgent,
                                   String createdAt, String expiresAt) {
    }

    @GetMapping("/pending")
    public List<PendingResponse> pending(@AuthenticationPrincipal Jwt jwt) {
        User user = principalResolver.resolve(jwt);
        return pushService.listPending(user).stream()
                .map(c -> new PendingResponse(c.getId(), c.getIpAddress(), c.getUserAgent(),
                        c.getCreatedAt().toString(), c.getExpiresAt().toString()))
                .toList();
    }

    @PostMapping("/{challengeId}/approve")
    public void approve(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID challengeId,
                        @RequestHeader("X-Device-Secret") String deviceSecret) {
        pushService.decide(principalResolver.resolve(jwt), challengeId, deviceSecret, true);
    }

    @PostMapping("/{challengeId}/deny")
    public void deny(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID challengeId,
                      @RequestHeader("X-Device-Secret") String deviceSecret) {
        pushService.decide(principalResolver.resolve(jwt), challengeId, deviceSecret, false);
    }
}
