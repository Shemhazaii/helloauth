package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.MfaEnrollmentResponse;
import com.shemhazaicraft.helloauth.account.dto.MfaRecoveryCodesResponse;
import com.shemhazaicraft.helloauth.account.dto.MfaStatusResponse;
import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.configs.MfaProperties;
import com.shemhazaicraft.helloauth.mfa.MfaSecretCipher;
import com.shemhazaicraft.helloauth.mfa.MfaService;
import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

/**
 * Self-service MFA enrollment (start / confirm / disable / regen recovery
 * codes). The login-side challenge lives in the mfa package; this class only
 * manages the enrolled state.
 */
@Service
public class AccountMfaService {

    private static final String ISSUER = "HelloAuth";

    private final UserRepository userRepository;
    private final MfaService mfaService;
    private final MfaSecretCipher mfaSecretCipher;
    private final MfaProperties properties;
    private final AuditService auditService;

    public AccountMfaService(
            UserRepository userRepository,
            MfaService mfaService,
            MfaSecretCipher mfaSecretCipher,
            MfaProperties properties,
            AuditService auditService
    ) {
        this.userRepository = userRepository;
        this.mfaService = mfaService;
        this.mfaSecretCipher = mfaSecretCipher;
        this.properties = properties;
        this.auditService = auditService;
    }

    public MfaStatusResponse status(User user) {
        return new MfaStatusResponse(user.isMfaEnabled(), canEnroll(user));
    }

    @Transactional
    public MfaEnrollmentResponse startEnrollment(User user) {
        if (!properties.enabled() || !canEnroll(user)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "MFA enrollment is not available");
        }
        if (user.isMfaEnabled()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "MFA is already enabled");
        }

        String secret = mfaService.generateSecret();
        // At rest the column holds AES-256-GCM ciphertext; only the
        // plaintext goes back to the client for QR/manual entry.
        user.setMfaSecret(mfaSecretCipher.encrypt(secret));
        userRepository.save(user);

        String otpauthUri = mfaService.buildOtpAuthUri(secret, user.getUsername(), ISSUER);
        return new MfaEnrollmentResponse(secret, otpauthUri,
                mfaService.generateQrCodeDataUri(secret, user.getUsername(), ISSUER));
    }

    @Transactional
    public MfaRecoveryCodesResponse confirmEnrollment(User user, String code) {
        if (user.getMfaSecret() == null || user.isMfaEnabled()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "No pending MFA enrollment");
        }
        if (!mfaService.verifyCode(mfaSecretCipher.decryptOrPlaintext(user.getMfaSecret()), code)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid authentication code");
        }

        List<String> codes = mfaService.generateRecoveryCodes();
        user.setMfaEnabled(true);
        user.setMfaRecoveryCodes(mfaService.writeStoredCodes(
                codes.stream().map(mfaService::hashRecoveryCode).toList()));
        userRepository.save(user);

        auditService.record(
                AuditService.MFA_ENROLLED, AuditService.SUCCESS,
                user.getUsername(), null, "TOTP MFA enabled");
        return new MfaRecoveryCodesResponse(codes);
    }

    @Transactional
    public void disable(User user, String code) {
        if (!user.isMfaEnabled()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "MFA is not enabled");
        }
        requireValidCode(user, code);

        user.setMfaEnabled(false);
        user.setMfaSecret(null);
        user.setMfaRecoveryCodes(null);
        userRepository.save(user);

        auditService.record(
                AuditService.MFA_DISABLED, AuditService.SUCCESS,
                user.getUsername(), null, "TOTP MFA disabled");
    }

    @Transactional
    public MfaRecoveryCodesResponse regenerateRecoveryCodes(User user, String code) {
        if (!user.isMfaEnabled()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "MFA is not enabled");
        }
        // Regeneration requires a live authenticator code: recovery codes are
        // for logging in when the device is gone, not for minting new ones.
        if (!mfaService.verifyCode(mfaSecretCipher.decryptOrPlaintext(user.getMfaSecret()), code)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid authentication code");
        }

        List<String> codes = mfaService.generateRecoveryCodes();
        user.setMfaRecoveryCodes(mfaService.writeStoredCodes(
                codes.stream().map(mfaService::hashRecoveryCode).toList()));
        userRepository.save(user);

        auditService.record(
                AuditService.MFA_RECOVERY_REGENERATED, AuditService.SUCCESS,
                user.getUsername(), null, "Recovery codes regenerated");
        return new MfaRecoveryCodesResponse(codes);
    }

    private void requireValidCode(User user, String code) {
        if (mfaService.verifyCode(mfaSecretCipher.decryptOrPlaintext(user.getMfaSecret()), code)) {
            return;
        }
        List<String> stored = mfaService.readStoredCodes(user.getMfaRecoveryCodes());
        int index = mfaService.matchRecoveryCode(stored, code);
        if (index < 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid authentication code");
        }
        stored.remove(index);
        user.setMfaRecoveryCodes(mfaService.writeStoredCodes(stored));
    }

    /**
     * Enrollment gating: enforce-role restricts WHO may enroll (login-side
     * challenge applies to everyone who is enrolled, whatever their role).
     */
    private boolean canEnroll(User user) {
        String enforceRole = properties.enforceRole();
        if (enforceRole == null || enforceRole.isBlank()) {
            return true;
        }
        String required = enforceRole.startsWith("ROLE_")
                ? enforceRole.substring(5)
                : enforceRole;
        return user.getRoles().stream().anyMatch(role -> required.equals(role.getName()));
    }
}
