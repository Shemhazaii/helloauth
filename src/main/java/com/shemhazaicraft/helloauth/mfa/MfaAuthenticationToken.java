package com.shemhazaicraft.helloauth.mfa;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

import java.util.Collection;
import java.util.List;

/**
 * Second-factor authentication token: username comes from the pending
 * session marker, code from the /mfa form submission.
 */
public class MfaAuthenticationToken extends AbstractAuthenticationToken {

    private final String username;
    private final String code;
    private String pushChallengeId;
    private boolean rememberDevice;
    private boolean recoveryUsed;

    private MfaAuthenticationToken(
            String username,
            String code,
            Collection<? extends GrantedAuthority> authorities
    ) {
        super(authorities);
        this.username = username;
        this.code = code;
        setAuthenticated(authorities != null && !authorities.isEmpty());
    }

    public static MfaAuthenticationToken unauthenticated(String username, String code) {
        return new MfaAuthenticationToken(username, code, List.of());
    }

    public static MfaAuthenticationToken authenticated(
            String username,
            Collection<? extends GrantedAuthority> authorities
    ) {
        return new MfaAuthenticationToken(username, null, authorities);
    }

    public String getUsername() {
        return username;
    }

    public String getCode() {
        return code;
    }

    public String getPushChallengeId() {
        return pushChallengeId;
    }

    public void setPushChallengeId(String pushChallengeId) {
        this.pushChallengeId = pushChallengeId;
    }

    public boolean isRememberDevice() {
        return rememberDevice;
    }

    public void setRememberDevice(boolean rememberDevice) {
        this.rememberDevice = rememberDevice;
    }

    public boolean isRecoveryUsed() {
        return recoveryUsed;
    }

    public void setRecoveryUsed(boolean recoveryUsed) {
        this.recoveryUsed = recoveryUsed;
    }

    @Override
    public Object getCredentials() {
        return code;
    }

    @Override
    public Object getPrincipal() {
        return username;
    }
}
