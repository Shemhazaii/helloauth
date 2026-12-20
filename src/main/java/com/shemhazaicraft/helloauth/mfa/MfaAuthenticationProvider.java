package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;

/**
 * Validates the second factor (TOTP or one-time recovery code) for a user
 * that already passed the password step. Deliberately NOT a bean: exposing
 * an AuthenticationProvider bean would hijack the global AuthenticationManager
 * and break form login. The MFA filter builds it into its own ProviderManager.
 */
public class MfaAuthenticationProvider implements AuthenticationProvider {

    private final UserRepository userRepository;
    private final MfaService mfaService;
    private final MfaSecretRepository mfaSecretRepository;
    private final MfaSecretCipher mfaSecretCipher;
    private final MfaPushService pushService;
    private final MfaDeviceRepository deviceRepository;

    public MfaAuthenticationProvider(UserRepository userRepository, MfaService mfaService,
                                     MfaSecretRepository mfaSecretRepository,
                                     MfaSecretCipher mfaSecretCipher,
                                     MfaPushService pushService,
                                     MfaDeviceRepository deviceRepository) {
        this.userRepository = userRepository;
        this.mfaService = mfaService;
        this.mfaSecretRepository = mfaSecretRepository;
        this.mfaSecretCipher = mfaSecretCipher;
        this.pushService = pushService;
        this.deviceRepository = deviceRepository;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        MfaAuthenticationToken token = (MfaAuthenticationToken) authentication;

        User user = userRepository.findByUsername(token.getUsername())
                .orElseThrow(() -> new BadCredentialsException("Invalid authentication code"));

        boolean pushApproval = token.getPushChallengeId() != null
                && !token.getPushChallengeId().isBlank();
        if (pushApproval) {
            // Device-only second factor: a paired authenticator phone
            // is enough; TOTP enrollment is not required for this path.
            if (!deviceRepository.existsByUserAndRevokedAtIsNull(user)) {
                throw new BadCredentialsException("MFA not enrolled");
            }
        } else if (!user.isMfaEnabled()
                || mfaSecretRepository.findByUserAndConfirmedTrueOrderByCreatedAtAsc(user).isEmpty()) {
            throw new BadCredentialsException("MFA not enrolled");
        }

        boolean recoveryUsed = false;
        if (pushApproval) {
            // Push approval: the challenge must be approved for THIS session
            // and is consumed on redemption. The OTT factor models the
            // one-time approval as the second factor, same as a TOTP code.
            String sessionId = token.getDetails() instanceof
                    org.springframework.security.web.authentication.WebAuthenticationDetails details
                    ? details.getSessionId() : null;
            boolean approved = sessionId != null;
            if (approved) {
                try {
                    approved = pushService.redeemForSession(
                            java.util.UUID.fromString(token.getPushChallengeId()),
                            sessionId, token.getUsername());
                } catch (IllegalArgumentException ex) {
                    approved = false;
                }
            }
            if (!approved) {
                throw new BadCredentialsException("Invalid authentication code");
            }
        } else {
            boolean totpOk = mfaSecretRepository
                    .findByUserAndConfirmedTrueOrderByCreatedAtAsc(user).stream()
                    .map(secret -> mfaSecretCipher.decryptOrPlaintext(secret.getSecret()))
                    .anyMatch(plaintext -> mfaService.verifyCode(plaintext, token.getCode()));
            if (!totpOk) {
                List<String> stored = mfaService.readStoredCodes(user.getMfaRecoveryCodes());
                int index = mfaService.matchRecoveryCode(stored, token.getCode());
                if (index < 0) {
                    throw new BadCredentialsException("Invalid authentication code");
                }
                stored.remove(index);
                user.setMfaRecoveryCodes(mfaService.writeStoredCodes(stored));
                userRepository.save(user);
                recoveryUsed = true;
            }
        }

        // SS7 JwtGenerator derives authenticationTime from FactorGrantedAuthority
        // authorities on the session principal (see DaoAuthenticationProvider,
        // which attaches FACTOR_PASSWORD on normal logins). Without a factor
        // here, later token grants on this session fail with
        // "authenticationTime cannot be null". Password step was already
        // verified; the TOTP/recovery step is modelled as a one-time-token
        // factor whose issuedAt becomes the authentication time.
        List<org.springframework.security.core.GrantedAuthority> authorities = new java.util.ArrayList<>();
        authorities.add(org.springframework.security.core.authority.FactorGrantedAuthority
                .fromAuthority(org.springframework.security.core.authority.FactorGrantedAuthority.PASSWORD_AUTHORITY));
        authorities.add(org.springframework.security.core.authority.FactorGrantedAuthority
                .fromAuthority(org.springframework.security.core.authority.FactorGrantedAuthority.OTT_AUTHORITY));
        authorities.addAll(user.getRoles().stream()
                .map(role -> new SimpleGrantedAuthority("ROLE_" + role.getName()))
                .toList());

        MfaAuthenticationToken result = MfaAuthenticationToken.authenticated(
                user.getUsername(),
                authorities
        );
        result.setRecoveryUsed(recoveryUsed);
        result.setRememberDevice(token.isRememberDevice());
        return result;
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return MfaAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
