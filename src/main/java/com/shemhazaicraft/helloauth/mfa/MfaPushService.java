package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/**
 * Push-approval challenges: created at the second factor, decided from
 * the authenticator app, redeemed by the waiting browser session.
 */
@Service
public class MfaPushService {

    private static final Duration CHALLENGE_TTL = Duration.ofMinutes(5);

    private final MfaPushChallengeRepository challengeRepository;
    private final MfaDeviceRepository deviceRepository;
    private final PushNotificationSender pushSender;
    private final AuditService auditService;

    public MfaPushService(
            MfaPushChallengeRepository challengeRepository,
            MfaDeviceRepository deviceRepository,
            PushNotificationSender pushSender,
            AuditService auditService
    ) {
        this.challengeRepository = challengeRepository;
        this.deviceRepository = deviceRepository;
        this.pushSender = pushSender;
        this.auditService = auditService;
    }

    @Transactional
    public MfaPushChallenge createChallenge(User user, String sessionId,
                                            String ipAddress, String userAgent) {
        MfaPushChallenge challenge = new MfaPushChallenge(
                user, sessionId, ipAddress, userAgent, Instant.now().plus(CHALLENGE_TTL));
        challengeRepository.save(challenge);
        // Push is best-effort; the app polls as fallback and the browser
        // page polls for the decision. Sender must not throw into login.
        try {
            for (MfaDevice device : deviceRepository
                    .findByUserAndRevokedAtIsNullOrderByCreatedAtDesc(user)) {
                if (device.getPushToken() != null && !device.getPushToken().isBlank()) {
                    pushSender.sendLoginRequest(device, challenge);
                }
            }
        } catch (RuntimeException ex) {
            // Logged inside the sender; login continues regardless.
        }
        return challenge;
    }

    public List<MfaPushChallenge> listPending(User user) {
        return challengeRepository.findActiveByUserAndStatus(
                user, MfaPushChallenge.PENDING, Instant.now());
    }

    @Transactional
    public void decide(User user, UUID challengeId, String deviceSecret, boolean approve) {
        requireDeviceSecret(user, deviceSecret);
        MfaPushChallenge challenge = challengeRepository.findByIdAndUser(challengeId, user)
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "Challenge not found"));
        if (!challenge.isPending(Instant.now())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Challenge already decided");
        }
        challenge.setStatus(approve ? MfaPushChallenge.APPROVED : MfaPushChallenge.DENIED);
        challenge.setDecidedAt(Instant.now());
        challengeRepository.save(challenge);
        auditService.record(
                approve ? AuditService.MFA_PUSH_APPROVED : AuditService.MFA_PUSH_DENIED,
                AuditService.SUCCESS, user.getUsername(), null,
                (approve ? "Push challenge approved" : "Push challenge denied")
                        + ": " + challengeId);
    }

    /**
     * Redeem an approved challenge for the waiting browser session. Marks it
     * consumed so one approval cannot satisfy two logins.
     */
    @Transactional
    public boolean redeemForSession(UUID challengeId, String sessionId, String username) {
        return challengeRepository.findByIdAndSessionId(challengeId, sessionId)
                .filter(challenge -> challenge.getUser().getUsername().equals(username))
                .filter(challenge -> MfaPushChallenge.APPROVED.equals(challenge.getStatus())
                        && challenge.getExpiresAt().isAfter(Instant.now()))
                .map(challenge -> {
                    challenge.setStatus(MfaPushChallenge.CONSUMED);
                    challengeRepository.save(challenge);
                    return true;
                }).orElse(false);
    }

    /** Latest non-consumed challenge for a browser session, for /mfa polling. */
    public MfaPushChallenge latestForSession(String sessionId) {
        return challengeRepository.findBySessionIdOrderByCreatedAtDesc(sessionId).stream()
                .filter(c -> !MfaPushChallenge.CONSUMED.equals(c.getStatus()))
                .findFirst().orElse(null);
    }

    private void requireDeviceSecret(User user, String deviceSecret) {
        if (deviceSecret == null || deviceSecret.isBlank()
                || deviceRepository.findByDeviceSecretHash(hash(deviceSecret))
                        .filter(device -> device.getUser().getId().equals(user.getId())
                                && device.isActive())
                        .isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid device secret");
        }
    }

    public static String hash(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
