package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.AccountProfileResponse;
import com.shemhazaicraft.helloauth.account.dto.ChangePasswordRequest;
import com.shemhazaicraft.helloauth.account.dto.UpdateAccountProfileRequest;
import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.Comparator;
import java.util.List;

@Service
public class AccountService {

    private static final int MIN_PASSWORD_LENGTH = 8;

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;

    public AccountService(UserRepository userRepository, PasswordEncoder passwordEncoder, AuditService auditService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
    }

    public AccountProfileResponse profile(User user) {
        return new AccountProfileResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.isEnabled(),
                user.getRoles().stream()
                        .map(role -> role.getName())
                        .sorted(Comparator.naturalOrder())
                        .toList(),
                user.getPicture() != null,
                user.getCreatedAt(),
                user.getUpdatedAt()
        );
    }

    @Transactional
    public AccountProfileResponse updateProfile(User user, UpdateAccountProfileRequest request) {
        // Emails are stored lowercase (registration does the same): every
        // email-keyed login/lookup lowercases the input, so a mixed-case
        // write here would create an address that can never log in.
        String email = request.email() == null
                ? null
                : request.email().trim().toLowerCase(java.util.Locale.ROOT);

        if (email == null || email.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Email is required");
        }

        if (email.length() > 255 || !email.contains("@")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid email address");
        }

        if (!email.equalsIgnoreCase(user.getEmail())) {
            userRepository.findByEmail(email).ifPresent(existing -> {
                throw new ResponseStatusException(
                        HttpStatus.CONFLICT,
                        "Email is already in use"
                );
            });
            user.setEmail(email);
            userRepository.saveAndFlush(user);
        }

        return profile(user);
    }

    /**
     * NOTE: JWTs are stateless — already-issued access tokens stay valid
     * until expiry after a password change. Full session revocation would
     * require a token blocklist; out of scope for this iteration.
     */
    @Transactional
    public void changePassword(User user, ChangePasswordRequest request) {
        String current = request.currentPassword();
        String next = request.newPassword();

        if (current == null || current.isBlank() || next == null || next.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "currentPassword and newPassword are required"
            );
        }

        if (next.length() < MIN_PASSWORD_LENGTH) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "New password must be at least " + MIN_PASSWORD_LENGTH + " characters"
            );
        }

        if (!passwordEncoder.matches(current, user.getPassword())) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Current password does not match"
            );
        }

        if (passwordEncoder.matches(next, user.getPassword())) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "New password must differ from the current one"
            );
        }

        user.setPassword(passwordEncoder.encode(next));
        userRepository.saveAndFlush(user);

        auditService.record(
                AuditService.PASSWORD_CHANGE,
                AuditService.SUCCESS,
                user.getUsername(),
                null,
                "self-service"
        );
    }
}
