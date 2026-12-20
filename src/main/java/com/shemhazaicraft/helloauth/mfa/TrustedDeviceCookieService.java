package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.configs.MfaProperties;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;

/**
 * Signed "remember this device" cookie: deviceId.expiry.base64url(HMAC),
 * where the HMAC covers deviceId, expiry, and username. The deviceId itself
 * is only a handle — actual trust is decided server-side by
 * {@link TrustedDeviceService} (row must exist, be unrevoked, unexpired).
 * Cookies issued before this format carry a username instead of a
 * deviceId and no longer verify; users simply re-check "remember me" once.
 */
@Service
public class TrustedDeviceCookieService {

    public record Issued(String deviceId, ResponseCookie cookie) {
    }

    private final MfaProperties properties;

    public TrustedDeviceCookieService(MfaProperties properties) {
        this.properties = properties;
    }

    public Issued issue(String username) {
        String deviceId = UUID.randomUUID().toString();
        long expiry = Instant.now().plus(properties.rememberDeviceTtl()).getEpochSecond();
        String payload = deviceId + "." + expiry;
        String cookieValue = payload + "." +
                Base64.getUrlEncoder().withoutPadding().encodeToString(sign(payload, username));
        ResponseCookie cookie = ResponseCookie.from(properties.cookieName(), cookieValue)
                .httpOnly(true)
                .sameSite("Lax")
                .path("/")
                .maxAge(properties.rememberDeviceTtl())
                .build();
        return new Issued(deviceId, cookie);
    }

    /** Returns the deviceId when signature, expiry, and username all check out. */
    public Optional<String> parse(String cookieValue, String username) {
        if (!properties.rememberDeviceEnabled() || cookieValue == null || cookieValue.isBlank()) {
            return Optional.empty();
        }
        String[] parts = cookieValue.split("\\.");
        if (parts.length != 3) {
            return Optional.empty();
        }
        try {
            long expiry = Long.parseLong(parts[1]);
            if (Instant.now().getEpochSecond() > expiry) {
                return Optional.empty();
            }
            String payload = parts[0] + "." + parts[1];
            byte[] expectedSig = sign(payload, username);
            byte[] providedSig = Base64.getUrlDecoder().decode(parts[2]);
            if (!MessageDigest.isEqual(expectedSig, providedSig)) {
                return Optional.empty();
            }
            return Optional.of(parts[0]);
        } catch (RuntimeException ex) {
            return Optional.empty();
        }
    }

    private byte[] sign(String payload, String username) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(
                    properties.cookieSecret().getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return mac.doFinal((payload + "." + username).getBytes(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            throw new IllegalStateException("Cookie signing failed", ex);
        }
    }
}
