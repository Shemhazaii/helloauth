package com.shemhazaicraft.helloauth.mfa;

/**
 * Delivers a login-approval request to a paired authenticator device.
 * Implementations must never throw into the login flow: a failed push
 * only delays approval — the browser /mfa page polls as a fallback.
 */
public interface PushNotificationSender {

    void sendLoginRequest(MfaDevice device, MfaPushChallenge challenge);
}
