package com.shemhazaicraft.helloauth.mfa;

import org.springframework.security.core.AuthenticationException;

/** Raised when POST /mfa arrives without a live pending challenge. */
public class MfaChallengeExpiredException extends AuthenticationException {

    public MfaChallengeExpiredException(String message) {
        super(message);
    }
}
