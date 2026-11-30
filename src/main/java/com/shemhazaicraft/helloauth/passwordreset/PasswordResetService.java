package com.shemhazaicraft.helloauth.passwordreset;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.mail.Mailer;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;

/**
 * Self-service password reset + admin invite token flow.
 *
 * Security posture:
 * - response to forgot-password is intentionally identical whether or not
 *   the account exists (no user enumeration);
 * - only SHA-256 of the token is stored; tokens are single-use and expire;
 * - per-user request budget throttles abuse without leaking anything;
 * - a successful reset kills every live OAuth session for that user.
 */
@Service
@EnableConfigurationProperties(PasswordResetProperties.class)
public class PasswordResetService {

    private static final int MIN_PASSWORD_LENGTH = 8;
    private static final int MAX_PASSWORD_LENGTH = 72;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final UserRepository userRepository;
    private final PasswordResetRepository passwordResetRepository;
    private final PasswordResetProperties properties;
    private final PasswordEncoder passwordEncoder;
    private final Mailer mailer;
    private final AuditService auditService;
    private final JdbcTemplate jdbcTemplate;

    public PasswordResetService(
            UserRepository userRepository,
            PasswordResetRepository passwordResetRepository,
            PasswordResetProperties properties,
            PasswordEncoder passwordEncoder,
            Mailer mailer,
            AuditService auditService,
            JdbcTemplate jdbcTemplate
    ) {
        this.userRepository = userRepository;
        this.passwordResetRepository = passwordResetRepository;
        this.properties = properties;
        this.passwordEncoder = passwordEncoder;
        this.mailer = mailer;
        this.auditService = auditService;
        this.jdbcTemplate = jdbcTemplate;
    }

    /**
     * Public entry point for "forgot password". Always returns; the caller
     * must render the same response regardless of lookup outcome.
     */
    @Transactional
    public void requestReset(String identifier) {
        Optional<User> user = findUser(identifier);

        if (user.isEmpty()) {
            auditService.record(
                    AuditService.PASSWORD_RESET_REQUESTED,
                    AuditService.FAILURE,
                    identifier,
                    null,
                    "unknown account"
            );
            return;
        }

        User target = user.get();

        if (overBudget(target.getId(), PasswordResetToken.Purpose.RESET)) {
            auditService.record(
                    AuditService.PASSWORD_RESET_REQUESTED,
                    AuditService.FAILURE,
                    target.getUsername(),
                    null,
                    "rate-limited"
            );
            return;
        }

        issueToken(target, PasswordResetToken.Purpose.RESET);

        auditService.record(
                AuditService.PASSWORD_RESET_REQUESTED,
                AuditService.SUCCESS,
                target.getUsername(),
                null,
                "email=" + maskEmail(target.getEmail())
        );
    }

    /**
     * Admin-invite variant: same token machinery, different wording and
     * audit event. Called from the admin user-creation path.
     */
    @Transactional
    public void inviteUser(User target) {
        issueToken(target, PasswordResetToken.Purpose.INVITE);

        auditService.record(
                AuditService.USER_INVITED,
                AuditService.SUCCESS,
                target.getUsername(),
                null,
                "email=" + maskEmail(target.getEmail())
        );
    }

    /**
     * Public-signup variant: account stays disabled until the emailed
     * VERIFY link is redeemed (see submitVerification).
     */
    @Transactional
    public void issueVerificationEmail(User target) {
        issueToken(target, PasswordResetToken.Purpose.VERIFY);
    }

    @Transactional
    public void submitReset(String rawToken, String newPassword) {
        if (rawToken == null || rawToken.isBlank()) {
            throw invalidLink("Invalid or expired reset link");
        }

        PasswordResetToken token =
                passwordResetRepository.findByTokenHash(sha256Hex(rawToken));

        if (token == null
                || token.getUsedAt() != null
                || token.getExpiresAt().isBefore(Instant.now())
                || token.getPurpose() == PasswordResetToken.Purpose.VERIFY) {
            // VERIFY tokens only activate accounts; they must never double
            // as password-set links.
            throw invalidLink("Invalid or expired reset link");
        }

        if (newPassword == null
                || newPassword.length() < MIN_PASSWORD_LENGTH
                || newPassword.length() > MAX_PASSWORD_LENGTH) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Password must be between " + MIN_PASSWORD_LENGTH
                            + " and " + MAX_PASSWORD_LENGTH + " characters"
            );
        }

        User user = userRepository.findById(token.getUserId())
                .orElseThrow(() -> invalidLink("Invalid or expired reset link"));

        if (passwordEncoder.matches(newPassword, user.getPassword())) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "New password must differ from the current one"
            );
        }

        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.saveAndFlush(user);

        token.setUsedAt(Instant.now());
        passwordResetRepository.saveAndFlush(token);

        revokeAllSessions(user.getUsername());

        auditService.record(
                AuditService.PASSWORD_RESET,
                AuditService.SUCCESS,
                user.getUsername(),
                null,
                "purpose=" + token.getPurpose() + "; sessions revoked"
        );
    }

    /**
     * Redeem a public-signup VERIFY link: flips the pending account to
     * enabled. Idempotent for already-active accounts so a double-clicked
     * mail link does not error out.
     */
    @Transactional
    public void submitVerification(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            throw invalidLink("Invalid or expired verification link");
        }

        PasswordResetToken token =
                passwordResetRepository.findByTokenHash(sha256Hex(rawToken));

        if (token == null
                || token.getPurpose() != PasswordResetToken.Purpose.VERIFY
                || token.getUsedAt() != null
                || token.getExpiresAt().isBefore(Instant.now())) {
            throw invalidLink("Invalid or expired verification link");
        }

        User user = userRepository.findById(token.getUserId())
                .orElseThrow(
                        () -> invalidLink("Invalid or expired verification link")
                );

        token.setUsedAt(Instant.now());
        passwordResetRepository.saveAndFlush(token);

        boolean activated = false;
        if (!user.isEnabled()) {
            user.setEnabled(true);
            userRepository.saveAndFlush(user);
            activated = true;
        }

        auditService.record(
                AuditService.EMAIL_VERIFIED,
                AuditService.SUCCESS,
                user.getUsername(),
                null,
                activated ? "account activated" : "already active"
        );
    }

    private Optional<User> findUser(String identifier) {
        if (identifier == null || identifier.isBlank()) {
            return Optional.empty();
        }

        String trimmed = identifier.trim();

        Optional<User> byUsername = userRepository.findByUsername(trimmed);
        if (byUsername.isPresent()) {
            return byUsername;
        }

        return userRepository.findByEmail(trimmed.toLowerCase(java.util.Locale.ROOT));
    }

    private boolean overBudget(UUID userId, PasswordResetToken.Purpose purpose) {
        Instant windowStart = Instant.now().minus(properties.window());
        return passwordResetRepository.countByUserIdAndPurposeAndCreatedAtAfter(
                userId, purpose, windowStart) >= properties.maxRequestsPerWindow();
    }

    private void issueToken(User target, PasswordResetToken.Purpose purpose) {
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        String rawToken = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(random);

        PasswordResetToken token = new PasswordResetToken();
        token.setUserId(target.getId());
        token.setUsername(target.getUsername());
        token.setTokenHash(sha256Hex(rawToken));
        token.setPurpose(purpose);
        token.setExpiresAt(Instant.now().plus(properties.ttl()));
        token.setRequestedIp(auditService.currentIp());
        passwordResetRepository.saveAndFlush(token);

        String path = purpose == PasswordResetToken.Purpose.VERIFY
                ? "/verify-email?token="
                : "/reset-password?token=";
        String link = properties.webBaseUrl() + path + rawToken;
        long ttlMinutes = Math.max(1, properties.ttl().toMinutes());

        if (purpose == PasswordResetToken.Purpose.RESET) {
            mailer.send(
                    target.getEmail(),
                    "Reset your HelloAuth password",
                    """
                    Hi %s,

                    someone asked to reset your HelloAuth password.

                    Open this link to choose a new password (valid for %d minutes):
                    %s

                    If you did not request this, ignore the email — your
                    password stays unchanged.
                    """.formatted(target.getUsername(), ttlMinutes, link)
            );
        } else if (purpose == PasswordResetToken.Purpose.VERIFY) {
            mailer.send(
                    target.getEmail(),
                    "Confirm your HelloAuth account",
                    """
                    Hi %s,

                    thanks for signing up for HelloAuth.

                    Open this link to confirm your email and activate your
                    account (valid for %d minutes):
                    %s

                    Until confirmed you cannot sign in. If you did not sign
                    up, ignore this email — the account stays inactive.
                    """.formatted(target.getUsername(), ttlMinutes, link)
            );
        } else {
            mailer.send(
                    target.getEmail(),
                    "Your HelloAuth account invite",
                    """
                    Hi %s,

                    an administrator created your HelloAuth account.

                    Open this link to set your password (valid for %d minutes):
                    %s

                    After setting a password you can sign in at %s.
                    """.formatted(
                            target.getUsername(),
                            ttlMinutes,
                            link,
                            properties.webBaseUrl() + "/login")
            );
        }
    }

    private void revokeAllSessions(String username) {
        jdbcTemplate.update("""
                DELETE FROM oauth_session_device
                WHERE authorization_id IN (
                    SELECT id FROM oauth2_authorization WHERE principal_name = ?
                )
                """, username);
        jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE principal_name = ?",
                username);
    }

    private static ResponseStatusException invalidLink(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    private static String maskEmail(String email) {
        int at = email.indexOf('@');
        if (at <= 1) {
            return "***";
        }
        return email.charAt(0) + "***" + email.substring(at);
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(
                    digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
