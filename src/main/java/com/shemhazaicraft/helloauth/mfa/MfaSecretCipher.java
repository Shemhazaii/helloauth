package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.configs.MfaProperties;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Encrypts TOTP secrets at rest with AES-256-GCM.
 *
 * Stored format: {@code enc:v1:} + base64(iv || ciphertext+tag), with a
 * fresh random 12-byte IV per encryption. Rows written before encryption
 * existed hold the raw base32 secret; {@link #decryptOrPlaintext} passes
 * those through unchanged so already-enrolled users keep working until they
 * re-enroll. Writes always go through {@link #encrypt}.
 *
 * Key comes from {@code helloauth.security.mfa.encryption-key} (base64,
 * exactly 32 bytes) — {@code HELLOAUTH_MFA_ENCRYPTION_KEY} in prod. A
 * missing or malformed key fails startup rather than silently storing
 * plaintext.
 */
@Component
public class MfaSecretCipher {

    public static final String PREFIX = "enc:v1:";
    private static final int IV_LENGTH_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;
    private static final int KEY_LENGTH_BYTES = 32;

    private final SecretKeySpec keySpec;
    private final SecureRandom random = new SecureRandom();

    public MfaSecretCipher(MfaProperties properties) {
        String encoded = properties.encryptionKey();
        if (encoded == null || encoded.isBlank()) {
            throw new IllegalStateException(
                    "helloauth.security.mfa.encryption-key is not set; "
                            + "refusing to store TOTP secrets in plaintext");
        }
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(encoded.trim());
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException(
                    "helloauth.security.mfa.encryption-key is not valid base64", ex);
        }
        if (keyBytes.length != KEY_LENGTH_BYTES) {
            throw new IllegalStateException(
                    "helloauth.security.mfa.encryption-key must decode to exactly "
                            + KEY_LENGTH_BYTES + " bytes, got " + keyBytes.length);
        }
        this.keySpec = new SecretKeySpec(keyBytes, "AES");
    }

    public String encrypt(String plaintextSecret) {
        if (plaintextSecret == null) {
            return null;
        }
        try {
            byte[] iv = new byte[IV_LENGTH_BYTES];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintextSecret.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] combined = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);
            return PREFIX + Base64.getEncoder().encodeToString(combined);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to encrypt MFA secret", ex);
        }
    }

    /**
     * Decrypts an {@code enc:v1:} value, or returns legacy plaintext as-is.
     * Throws on corrupted/tampered ciphertext — callers treat that as an
     * invalid code, never as a valid secret.
     */
    public String decryptOrPlaintext(String stored) {
        if (stored == null || !stored.startsWith(PREFIX)) {
            return stored;
        }
        try {
            byte[] combined = Base64.getDecoder().decode(stored.substring(PREFIX.length()));
            if (combined.length <= IV_LENGTH_BYTES) {
                throw new IllegalStateException("ciphertext too short");
            }
            byte[] iv = new byte[IV_LENGTH_BYTES];
            byte[] ciphertext = new byte[combined.length - IV_LENGTH_BYTES];
            System.arraycopy(combined, 0, iv, 0, IV_LENGTH_BYTES);
            System.arraycopy(combined, IV_LENGTH_BYTES, ciphertext, 0, ciphertext.length);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            return new String(cipher.doFinal(ciphertext), java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to decrypt MFA secret", ex);
        }
    }
}
