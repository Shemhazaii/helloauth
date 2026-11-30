package com.shemhazaicraft.helloauth.passwordreset;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Unauthenticated reset endpoints under the /api/v1/public/** permitAll
 * matcher; CSRF still applies (default filter chain), so browser clients
 * must send the X-XSRF-TOKEN header like the login form does.
 */
@RestController
@RequestMapping("/api/v1/public/auth")
public class PublicAuthController {

    private final PasswordResetService passwordResetService;
    private final com.shemhazaicraft.helloauth.registration.RegistrationService registrationService;

    public PublicAuthController(
            PasswordResetService passwordResetService,
            com.shemhazaicraft.helloauth.registration.RegistrationService registrationService
    ) {
        this.passwordResetService = passwordResetService;
        this.registrationService = registrationService;
    }

    public record ForgotPasswordRequest(@NotBlank String identifier) {
    }

    public record ResetPasswordRequest(
            @NotBlank String token,
            @NotBlank String password
    ) {
    }

    public record RegisterRequest(
            @NotBlank @Size(min = 3, max = 50) String username,
            @NotBlank @Email @Size(max = 255) String email,
            @NotBlank @Size(min = 8, max = 72) String password
    ) {
    }

    public record VerifyEmailRequest(@NotBlank String token) {
    }

    /** Same 200 body whether or not the account exists. */
    @PostMapping("/forgot-password")
    public ResponseEntity<?> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request
    ) {
        passwordResetService.requestReset(request.identifier());

        return ResponseEntity.ok(java.util.Map.of(
                "message",
                "If that account exists, a reset link has been sent."
        ));
    }

    @PostMapping("/reset-password")
    public ResponseEntity<?> resetPassword(
            @Valid @RequestBody ResetPasswordRequest request
    ) {
        passwordResetService.submitReset(request.token(), request.password());

        return ResponseEntity.ok(java.util.Map.of(
                "message",
                "Password updated. You can sign in with your new password."
        ));
    }

    /**
     * Public sign-up: creates a DISABLED account and emails a VERIFY link.
     * The account cannot sign in until that link is opened.
     */
    @PostMapping("/register")
    public ResponseEntity<?> register(
            @Valid @RequestBody RegisterRequest request
    ) {
        registrationService.register(
                request.username(),
                request.email(),
                request.password()
        );

        return ResponseEntity.ok(java.util.Map.of(
                "message",
                "Check your inbox: a confirmation link activates your account."
        ));
    }

    @PostMapping("/verify-email")
    public ResponseEntity<?> verifyEmail(
            @Valid @RequestBody VerifyEmailRequest request
    ) {
        passwordResetService.submitVerification(request.token());

        return ResponseEntity.ok(java.util.Map.of(
                "message",
                "Email confirmed. You can sign in with your new account."
        ));
    }
}
