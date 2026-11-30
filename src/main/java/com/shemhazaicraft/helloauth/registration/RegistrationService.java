package com.shemhazaicraft.helloauth.registration;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.passwordreset.PasswordResetRepository;
import com.shemhazaicraft.helloauth.passwordreset.PasswordResetProperties;
import com.shemhazaicraft.helloauth.passwordreset.PasswordResetService;
import com.shemhazaicraft.helloauth.passwordreset.PasswordResetToken;
import com.shemhazaicraft.helloauth.user.Role;
import com.shemhazaicraft.helloauth.user.RoleRepository;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Public self-service sign-up with mandatory email verification.
 *
 * Security posture:
 * - the account is created DISABLED; the emailed VERIFY link is the only
 *   public path that activates it (PasswordResetService.submitVerification);
 * - sign-ups always get the plain USER role — the API never accepts a
 *   caller-supplied role;
 * - usernames must match a conservative pattern because they permanently
 *   key consent and token grants;
 * - per-IP sign-up budget caps spam account creation without needing an
 *   external rate limiter.
 */
@Service
@EnableConfigurationProperties(PasswordResetProperties.class)
public class RegistrationService {

    private static final Pattern USERNAME_PATTERN =
            Pattern.compile("[a-zA-Z0-9][a-zA-Z0-9_.-]{1,48}[a-zA-Z0-9]");

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final PasswordResetService passwordResetService;
    private final PasswordResetRepository passwordResetRepository;
    private final PasswordResetProperties properties;
    private final AuditService auditService;

    public RegistrationService(
            UserRepository userRepository,
            RoleRepository roleRepository,
            PasswordEncoder passwordEncoder,
            PasswordResetService passwordResetService,
            PasswordResetRepository passwordResetRepository,
            PasswordResetProperties properties,
            AuditService auditService
    ) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.passwordResetService = passwordResetService;
        this.passwordResetRepository = passwordResetRepository;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional
    public void register(String rawUsername, String rawEmail, String password) {
        String username = rawUsername == null ? "" : rawUsername.trim();
        String email = rawEmail == null
                ? ""
                : rawEmail.trim().toLowerCase(Locale.ROOT);

        if (!USERNAME_PATTERN.matcher(username).matches()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Username must be 3-50 characters using letters, digits,"
                            + " dot, dash or underscore"
            );
        }

        if (userRepository.existsByUsername(username)) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "That username is already taken"
            );
        }

        if (userRepository.existsByEmail(email)) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "That email is already registered"
            );
        }

        String ip = auditService.currentIp();
        Instant windowStart = Instant.now().minus(properties.window());
        if (passwordResetRepository.countByRequestedIpAndPurposeAndCreatedAtAfter(
                ip, PasswordResetToken.Purpose.VERIFY, windowStart)
                >= properties.signupIpLimit()) {
            auditService.record(
                    AuditService.USER_REGISTERED,
                    AuditService.FAILURE,
                    username,
                    null,
                    "sign-up IP budget exceeded"
            );
            throw new ResponseStatusException(
                    HttpStatus.TOO_MANY_REQUESTS,
                    "Too many sign-ups from this device. Try again later."
            );
        }

        Role userRole = roleRepository.findByName("USER")
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.INTERNAL_SERVER_ERROR,
                        "USER role is not seeded"
                ));

        User user = new User();
        user.setUsername(username);
        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(password));
        // The emailed VERIFY link is what flips this to true.
        user.setEnabled(false);
        user.setRoles(Set.of(userRole));

        User saved = userRepository.saveAndFlush(user);

        passwordResetService.issueVerificationEmail(saved);

        auditService.record(
                AuditService.USER_REGISTERED,
                AuditService.SUCCESS,
                saved.getUsername(),
                null,
                "roles=USER; pending email verification"
        );
    }
}
