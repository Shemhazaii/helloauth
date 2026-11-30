package com.shemhazaicraft.helloauth.passwordreset;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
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

    public PublicAuthController(PasswordResetService passwordResetService) {
        this.passwordResetService = passwordResetService;
    }

    public record ForgotPasswordRequest(@NotBlank String identifier) {
    }

    public record ResetPasswordRequest(
            @NotBlank String token,
            @NotBlank String password
    ) {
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
}
