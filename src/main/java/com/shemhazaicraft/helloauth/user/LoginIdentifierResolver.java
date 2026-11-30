package com.shemhazaicraft.helloauth.user;

import com.shemhazaicraft.helloauth.settings.LoginIdentifierPolicy;
import com.shemhazaicraft.helloauth.settings.SettingsService;
import org.springframework.stereotype.Service;

import java.util.Locale;
import java.util.Optional;

/**
 * Single place that maps a submitted login identifier (username or email,
 * per the admin-configurable policy) to a user, plus policy-independent
 * canonicalization used by the audit trail and lockout counters.
 *
 * Resolution order is ALWAYS username-first (mirrors PasswordResetService)
 * so the username/email cross-collision between the two unique constraints
 * resolves deterministically to the username owner.
 */
@Service
public class LoginIdentifierResolver {

    private final UserRepository userRepository;
    private final SettingsService settingsService;

    public LoginIdentifierResolver(
            UserRepository userRepository,
            SettingsService settingsService
    ) {
        this.userRepository = userRepository;
        this.settingsService = settingsService;
    }

    /** Policy-aware lookup for the login form. */
    public Optional<User> resolveForLogin(String identifier) {
        if (identifier == null || identifier.isBlank()) {
            return Optional.empty();
        }
        LoginIdentifierPolicy policy = settingsService.loginIdentifierPolicy();
        String trimmed = identifier.trim();

        if (policy != LoginIdentifierPolicy.EMAIL) {
            Optional<User> byUsername = userRepository.findByUsername(trimmed);
            if (byUsername.isPresent()) {
                return byUsername;
            }
        }
        if (policy != LoginIdentifierPolicy.USERNAME) {
            Optional<User> byEmail =
                    userRepository.findByEmail(trimmed.toLowerCase(Locale.ROOT));
            if (byEmail.isPresent()) {
                return byEmail;
            }
        }
        return Optional.empty();
    }

    /**
     * Maps any accepted identifier form to the account's canonical
     * username. Deliberately POLICY-INDEPENDENT: audit-derived counters
     * (login lockout, admin burst alerts) must share one bucket per
     * account no matter which identifier form was typed, so the per-account
     * failure budget cannot be split by alternating identifiers. Unresolvable
     * identifiers (unknown accounts) pass through unchanged.
     */
    public String canonicalUsername(String identifier) {
        if (identifier == null || identifier.isBlank()) {
            return identifier;
        }
        String trimmed = identifier.trim();

        Optional<User> byUsername = userRepository.findByUsername(trimmed);
        if (byUsername.isPresent()) {
            return byUsername.get().getUsername();
        }
        Optional<User> byEmail =
                userRepository.findByEmail(trimmed.toLowerCase(Locale.ROOT));
        if (byEmail.isPresent()) {
            return byEmail.get().getUsername();
        }
        return identifier;
    }
}
