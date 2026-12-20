package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.configs.MfaProperties;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class TrustedDeviceCookieServiceTest {

    private TrustedDeviceCookieService service() {
        return new TrustedDeviceCookieService(new MfaProperties(
                true, "", 6, 30, 1, 1, 8, 16, true, Duration.ofDays(30),
                "HELLOAUTH_MFA", "test-cookie-secret", 5, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    }

    @Test
    void issuedCookieParsesBackToItsDeviceId() {
        TrustedDeviceCookieService service = service();
        TrustedDeviceCookieService.Issued issued = service.issue("alice");
        assertThat(service.parse(issued.cookie().getValue(), "alice"))
                .contains(issued.deviceId());
    }

    @Test
    void cookieBoundToUsernameAndTamperEvident() {
        TrustedDeviceCookieService service = service();
        String value = service.issue("alice").cookie().getValue();
        assertThat(service.parse(value, "bob")).isEmpty();
        char[] chars = value.toCharArray();
        int sigStart = value.lastIndexOf('.') + 1;
        chars[sigStart] = chars[sigStart] == 'A' ? 'B' : 'A';
        assertThat(service.parse(new String(chars), "alice")).isEmpty();
    }

    @Test
    void legacyUsernameCookieNoLongerVerifies() {
        // Old format: base64url(username).expiry.sig — signature covered
        // only payload, so it must not parse as a deviceId.
        TrustedDeviceCookieService service = service();
        assertThat(service.parse("YWxpY2U.9999999999.AAAA", "alice")).isEmpty();
    }

    @Test
    void eachIssueMintsADifferentDeviceId() {
        TrustedDeviceCookieService service = service();
        assertThat(service.issue("alice").deviceId())
                .isNotEqualTo(service.issue("alice").deviceId());
    }
}
