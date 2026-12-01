package com.shemhazaicraft.helloauth.mfa;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.shemhazaicraft.helloauth.configs.MfaProperties;
import dev.samstevens.totp.code.CodeGenerator;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.HashingAlgorithm;
import dev.samstevens.totp.qr.QrData;
import dev.samstevens.totp.qr.QrGenerator;
import dev.samstevens.totp.qr.ZxingPngQrGenerator;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import dev.samstevens.totp.secret.SecretGenerator;
import dev.samstevens.totp.time.SystemTimeProvider;
import dev.samstevens.totp.time.TimeProvider;
import org.springframework.stereotype.Service;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * MFA service: TOTP generation/verification, recovery codes, QR codes.
 * Uses dev.samstevens.totp:totp library (MIT, zero deps).
 */
@Service
public class MfaService {

    private final MfaProperties properties;
    private final SecretGenerator secretGenerator;
    private final CodeGenerator codeGenerator;
    private final QrGenerator qrGenerator;
    private final TimeProvider timeProvider;
    private final SecureRandom random;
    // Local mapper: this app's context does not expose an ObjectMapper bean.
    private final ObjectMapper objectMapper = new ObjectMapper();

    public MfaService(MfaProperties properties) {
        this.properties = properties;
        // 20 bytes -> 32 base32 chars (160 bits), the TOTP standard size.
        this.secretGenerator = new DefaultSecretGenerator(20);
        this.codeGenerator = new DefaultCodeGenerator(HashingAlgorithm.SHA1, properties.codeLength());
        this.qrGenerator = new ZxingPngQrGenerator();
        this.timeProvider = new SystemTimeProvider();
        this.random = new SecureRandom();
    }

    /** Generate a new TOTP secret (base32, no padding). */
    public String generateSecret() {
        return secretGenerator.generate();
    }

    /** Build otpauth:// URI for QR code enrollment. */
    public String buildOtpAuthUri(String secret, String accountName, String issuer) {
        return String.format(
                "otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
                issuer, accountName, secret, issuer, properties.codeLength(), properties.timeStep()
        );
    }

    /** Generate QR code as base64 PNG data URI. The QR library builds the
     *  otpauth:// URI itself from these parts — feeding it an already-built
     *  URI nests it (otpauth://…/otpauth://…) and authenticator apps reject
     *  the scan. */
    public String generateQrCodeDataUri(String secret, String accountName, String issuer) {
        try {
            QrData qrData = new QrData.Builder()
                    .label(accountName)
                    .secret(secret)
                    .issuer(issuer)
                    .algorithm(HashingAlgorithm.SHA1)
                    .digits(properties.codeLength())
                    .period(properties.timeStep())
                    .build();
            byte[] png = qrGenerator.generate(qrData);
            return "data:image/png;base64," + Base64.getEncoder().encodeToString(png);
        } catch (Exception ex) {
            throw new IllegalStateException("QR generation failed", ex);
        }
    }

    /** The code a correct authenticator would show right now (tests/dev). */
    public String currentCode(String secret) {
        try {
            return codeGenerator.generate(secret, timeProvider.getTime() / properties.timeStep());
        } catch (dev.samstevens.totp.exceptions.CodeGenerationException ex) {
            throw new IllegalStateException("Code generation failed", ex);
        }
    }

    /** Verify a TOTP code against secret. Allows +/- allowed steps drift. */
    public boolean verifyCode(String secret, String code) {
        if (secret == null || code == null) {
            return false;
        }
        String normalizedCode = code.replaceAll("\\s+", "");
        if (!normalizedCode.matches("\\d{" + properties.codeLength() + "}")) {
            return false;
        }
        int timeStep = properties.timeStep();
        long currentStep = timeProvider.getTime() / timeStep;
        try {
            for (int i = -properties.allowedPastSteps(); i <= properties.allowedFutureSteps(); i++) {
                String expected = codeGenerator.generate(secret, currentStep + i);
                if (expected != null && MessageDigest.isEqual(
                        expected.getBytes(), normalizedCode.getBytes())) {
                    return true;
                }
            }
        } catch (dev.samstevens.totp.exceptions.CodeGenerationException ex) {
            return false;
        }
        return false;
    }

    /** Generate N recovery codes (base32 groups, returned plaintext once). */
    public List<String> generateRecoveryCodes() {
        String chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; // base32 alphabet
        return IntStream.range(0, properties.recoveryCodeCount())
                .mapToObj(i -> {
                    StringBuilder sb = new StringBuilder(properties.recoveryCodeLength());
                    for (int j = 0; j < properties.recoveryCodeLength(); j++) {
                        sb.append(chars.charAt(random.nextInt(chars.length())));
                    }
                    // Format in groups of 4 for readability: ABCD-EFGH-IJKL-MNOP
                    return IntStream.range(0, (sb.length() + 3) / 4)
                            .mapToObj(k -> sb.substring(k * 4, Math.min((k + 1) * 4, sb.length())))
                            .collect(Collectors.joining("-"));
                })
                .collect(Collectors.toList());
    }

    /** Hash a recovery code with SHA-256 + salt (stored as salt:hash). */
    public String hashRecoveryCode(String code) {
        String normalized = normalizeRecoveryCode(code);
        try {
            byte[] salt = new byte[16];
            random.nextBytes(salt);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(salt);
            md.update(normalized.getBytes());
            byte[] hash = md.digest();
            return Base64.getEncoder().encodeToString(salt) + ":" + Base64.getEncoder().encodeToString(hash);
        } catch (Exception ex) {
            throw new IllegalStateException("Recovery code hashing failed", ex);
        }
    }

    /** Verify a plaintext recovery code against stored salt:hash. */
    public boolean verifyRecoveryCode(String stored, String code) {
        if (stored == null || code == null || !stored.contains(":")) {
            return false;
        }
        String[] parts = stored.split(":", 2);
        try {
            byte[] salt = Base64.getDecoder().decode(parts[0]);
            byte[] expectedHash = Base64.getDecoder().decode(parts[1]);
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(salt);
            md.update(normalizeRecoveryCode(code).getBytes());
            return MessageDigest.isEqual(expectedHash, md.digest());
        } catch (Exception ex) {
            return false;
        }
    }

    /** Index of the matching recovery code in a stored-hash list, or -1. */
    public int matchRecoveryCode(List<String> storedHashes, String code) {
        if (storedHashes == null || code == null) {
            return -1;
        }
        for (int i = 0; i < storedHashes.size(); i++) {
            if (verifyRecoveryCode(storedHashes.get(i), code)) {
                return i;
            }
        }
        return -1;
    }

    /** Deserialize a jsonb column holding hashed recovery codes. */
    public List<String> readStoredCodes(String json) {
        if (json == null || json.isBlank()) {
            return new ArrayList<>();
        }
        try {
            return objectMapper.readValue(json, new TypeReference<List<String>>() {});
        } catch (Exception ex) {
            return new ArrayList<>();
        }
    }

    /** Serialize hashed recovery codes for the jsonb column. */
    public String writeStoredCodes(List<String> hashes) {
        try {
            return objectMapper.writeValueAsString(hashes);
        } catch (Exception ex) {
            throw new IllegalStateException("Recovery code serialization failed", ex);
        }
    }

    private String normalizeRecoveryCode(String code) {
        return code.replace("-", "").replace(" ", "").toUpperCase();
    }
}
