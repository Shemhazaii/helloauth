package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.configs.MfaProperties;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MfaSecretCipherTest {

    private static final String KEY_B64 =
            Base64.getEncoder().encodeToString(new byte[32]);

    private MfaSecretCipher cipherWithKey(String keyB64) {
        MfaProperties props = new MfaProperties(
                true, "", 6, 30, 1, 1, 8, 16, true, Duration.ofDays(30),
                "HELLOAUTH_MFA", "test-cookie-secret", 5, keyB64);
        return new MfaSecretCipher(props);
    }

    @Test
    void roundTripRestoresSecretAndHidesPlaintext() {
        MfaSecretCipher cipher = cipherWithKey(KEY_B64);
        String stored = cipher.encrypt("JBSWY3DPEHPK3PXP");
        assertThat(stored).startsWith("enc:v1:").doesNotContain("JBSWY3DPEHPK3PXP");
        assertThat(cipher.decryptOrPlaintext(stored)).isEqualTo("JBSWY3DPEHPK3PXP");
    }

    @Test
    void eachEncryptionUsesFreshIv() {
        MfaSecretCipher cipher = cipherWithKey(KEY_B64);
        assertThat(cipher.encrypt("JBSWY3DPEHPK3PXP"))
                .isNotEqualTo(cipher.encrypt("JBSWY3DPEHPK3PXP"));
    }

    @Test
    void legacyPlaintextPassesThroughUnchanged() {
        MfaSecretCipher cipher = cipherWithKey(KEY_B64);
        assertThat(cipher.decryptOrPlaintext("JBSWY3DPEHPK3PXP"))
                .isEqualTo("JBSWY3DPEHPK3PXP");
        assertThat(cipher.decryptOrPlaintext(null)).isNull();
    }

    @Test
    void tamperedCiphertextIsRejected() {
        MfaSecretCipher cipher = cipherWithKey(KEY_B64);
        String stored = cipher.encrypt("JBSWY3DPEHPK3PXP");
        char[] chars = stored.toCharArray();
        // Flip a base64 char inside the ciphertext body (not the prefix).
        int i = MfaSecretCipher.PREFIX.length() + 4;
        chars[i] = chars[i] == 'A' ? 'B' : 'A';
        assertThatThrownBy(() -> cipher.decryptOrPlaintext(new String(chars)))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void missingOrWrongLengthKeyFailsFast() {
        assertThatThrownBy(() -> cipherWithKey(null))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> cipherWithKey(
                Base64.getEncoder().encodeToString(new byte[16])))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> cipherWithKey("not-base64!!!"))
                .isInstanceOf(IllegalStateException.class);
    }
}
