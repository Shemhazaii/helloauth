package com.shemhazaicraft.helloauth.mfa;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/**
 * QR pairing for the authenticator app. A logged-in web user generates a
 * short-lived single-use code; scanning it redeems it for a device row
 * plus a long-lived device JWT (sub = user id, same signing key as SAS, so
 * the resource-server chains accept it). Push approval remains a second
 * factor, so pairing requires MFA to already be enabled.
 */
@Service
public class MfaPairingService {

    private static final Duration CODE_TTL = Duration.ofMinutes(10);
    private static final Duration DEVICE_JWT_TTL = Duration.ofDays(30);

    private final MfaPairingCodeRepository pairingCodeRepository;
    private final MfaDeviceService deviceService;
    private final JwtEncoder jwtEncoder;
    private final AuditService auditService;
    private final String issuer;
    private final SecureRandom random = new SecureRandom();

    public MfaPairingService(
            MfaPairingCodeRepository pairingCodeRepository,
            MfaDeviceService deviceService,
            JwtEncoder jwtEncoder,
            AuditService auditService,
            @Value("${helloauth.public-base-url:http://localhost:9000}") String issuer
    ) {
        this.pairingCodeRepository = pairingCodeRepository;
        this.deviceService = deviceService;
        this.jwtEncoder = jwtEncoder;
        this.auditService = auditService;
        this.issuer = issuer;
    }

    public record PairingCodeResult(String code, String qrDataUri, String expiresAt) {
    }

    public record RedeemResult(String accessToken, String expiresAt, UUID deviceId, String username) {
    }

    @Transactional
    public PairingCodeResult generate(User user) {
        if (!user.isMfaEnabled()) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT, "Enable two-factor authentication before pairing");
        }
        pairingCodeRepository.deleteByUser(user);
        String code = randomCode();
        Instant expiresAt = Instant.now().plus(CODE_TTL);
        pairingCodeRepository.save(new MfaPairingCode(
                user, MfaPushService.hash(code), expiresAt));
        String payload = issuer + "/pair?code=" + code;
        return new PairingCodeResult(code, qrDataUri(payload), expiresAt.toString());
    }

    @Transactional
    public RedeemResult redeem(String code, String deviceSecret, String deviceName) {
        MfaPairingCode pairing = pairingCodeRepository.findByCodeHash(MfaPushService.hash(code))
                .filter(p -> p.isRedeemable(Instant.now()))
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.UNAUTHORIZED, "Invalid or expired pairing code"));
        User user = pairing.getUser();
        if (!user.isMfaEnabled()) {
            throw new ResponseStatusException(
                    HttpStatus.CONFLICT, "MFA is no longer enabled for this account");
        }
        pairing.setUsedAt(Instant.now());
        pairingCodeRepository.save(pairing);

        MfaDevice device = deviceService.register(user, deviceSecret, deviceName, null);
        String token = jwtEncoder.encode(JwtEncoderParameters.from(
                JwtClaimsSet.builder()
                        .issuer(issuer)
                        .subject(user.getId().toString())
                        .audience(java.util.List.of("helloauth-authenticator"))
                        .issuedAt(Instant.now())
                        .expiresAt(Instant.now().plus(DEVICE_JWT_TTL))
                        .build())).getTokenValue();
        auditService.record(
                AuditService.DEVICE_PAIRED, AuditService.SUCCESS,
                user.getUsername(), null, "Authenticator paired: " + device.getId());
        return new RedeemResult(token, Instant.now().plus(DEVICE_JWT_TTL).toString(),
                device.getId(), user.getUsername());
    }

    private String randomCode() {
        byte[] buf = new byte[24];
        random.nextBytes(buf);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
    }

    private String qrDataUri(String content) {
        try {
            Map<EncodeHintType, Object> hints = new HashMap<>();
            hints.put(EncodeHintType.CHARACTER_SET, StandardCharsets.UTF_8.name());
            BitMatrix matrix = new QRCodeWriter().encode(
                    content, BarcodeFormat.QR_CODE, 320, 320, hints);
            BufferedImage image = new BufferedImage(320, 320, BufferedImage.TYPE_INT_RGB);
            for (int y = 0; y < 320; y++) {
                for (int x = 0; x < 320; x++) {
                    image.setRGB(x, y, matrix.get(x, y) ? 0x000000 : 0xFFFFFF);
                }
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            javax.imageio.ImageIO.write(image, "png", out);
            return "data:image/png;base64," + Base64.getEncoder().encodeToString(out.toByteArray());
        } catch (WriterException | IOException ex) {
            throw new IllegalStateException("QR generation failed", ex);
        }
    }
}
