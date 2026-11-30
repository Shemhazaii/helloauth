package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.configs.MfaProperties;
import org.springframework.http.HttpCookie;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;

/**
 * Signed "remember this device" cookie: base64url(username).expiry.base64url(HMAC).
 * Lets a user skip the TOTP challenge on a trusted device for a limited time.
 */
@Service
public class TrustedDeviceCookieService {

    private final MfaProperties properties;

    public TrustedDeviceCookieService(MfaProperties properties) {
        this.properties = properties;
    }

    public ResponseCookie create(String username) {
        long expiry = Instant.now().plus(properties.rememberDeviceTtl()).getEpochSecond();
        String payload = encode(username) + "." + expiry;
        String cookieValue = payload + "." +
                Base64.getUrlEncoder().withoutPadding().encodeToString(sign(payload));
        return ResponseCookie.from(properties.cookieName(), cookieValue)
                .httpOnly(true)
                .sameSite("Lax")
                .path("/")
                .maxAge(properties.rememberDeviceTtl())
                .build();
    }

    public boolean verify(String cookieValue, String username) {
        if (!properties.rememberDeviceEnabled() || cookieValue == null || cookieValue.isBlank()) {
            return false;
        }
        String[] parts = cookieValue.split("\\.");
        if (parts.length != 3) {
            return false;
        }
        try {
            long expiry = Long.parseLong(parts[1]);
            if (Instant.now().getEpochSecond() > expiry) {
                return false;
            }
            String payload = parts[0] + "." + parts[1];
            byte[] expectedSig = sign(payload);
            byte[] providedSig = Base64.getUrlDecoder().decode(parts[2]);
            if (!MessageDigest.isEqual(expectedSig, providedSig)) {
                return false;
            }
            return decode(parts[0]).equals(username);
        } catch (RuntimeException ex) {
            return false;
        }
    }

    /** Extract the cookie value from a request's cookies. */
    public String readCookieValue(HttpCookie cookie) {
        return cookie == null ? null : cookie.getValue();
    }

    private byte[] sign(String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(
                    properties.cookieSecret().getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            throw new IllegalStateException("Cookie signing failed", ex);
        }
    }

    private String encode(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private String decode(String s) {
        return new String(Base64.getUrlDecoder().decode(s), StandardCharsets.UTF_8);
    }
}
