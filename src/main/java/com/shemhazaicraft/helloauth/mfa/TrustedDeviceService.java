package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.configs.MfaProperties;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/**
 * Server-side half of "remember this device". The browser cookie carries a
 * random deviceId; only its SHA-256 hash is stored. Trust is granted only
 * when the row exists, is unrevoked, and has not expired — revoking a row
 * invalidates the cookie immediately, even before its max-age runs out.
 */
@Service
public class TrustedDeviceService {

    private final TrustedDeviceRepository repository;
    private final MfaProperties properties;

    public TrustedDeviceService(TrustedDeviceRepository repository, MfaProperties properties) {
        this.repository = repository;
        this.properties = properties;
    }

    public String newDeviceId() {
        return UUID.randomUUID().toString();
    }

    @Transactional
    public Instant register(User user, String deviceId, String userAgent, String ipAddress) {
        Instant expiresAt = Instant.now().plus(properties.rememberDeviceTtl());
        repository.findByTokenHash(hash(deviceId))
                .ifPresentOrElse(existing -> {
                    existing.setExpiresAt(expiresAt);
                    existing.setRevokedAt(null);
                    existing.setUserAgent(userAgent);
                    existing.setIpAddress(ipAddress);
                    repository.save(existing);
                }, () -> repository.save(new TrustedDevice(
                        user, hash(deviceId), userAgent, ipAddress, expiresAt)));
        return expiresAt;
    }

    @Transactional(readOnly = true)
    public boolean isTrusted(String username, String deviceId) {
        if (!properties.rememberDeviceEnabled() || deviceId == null || deviceId.isBlank()) {
            return false;
        }
        return repository.findByTokenHash(hash(deviceId))
                .map(device -> device.getUser().getUsername().equals(username)
                        && device.isActive(Instant.now()))
                .orElse(false);
    }

    public List<TrustedDevice> listActive(User user) {
        Instant now = Instant.now();
        return repository.findByUserAndRevokedAtIsNullOrderByCreatedAtDesc(user).stream()
                .filter(device -> device.isActive(now))
                .toList();
    }

    /** Revoke one device by its id; false when it is not the user's. */
    @Transactional
    public boolean revoke(User user, UUID deviceId) {
        return repository.findById(deviceId)
                .filter(device -> device.getUser().getId().equals(user.getId()))
                .filter(device -> device.getRevokedAt() == null)
                .map(device -> {
                    device.setRevokedAt(Instant.now());
                    repository.save(device);
                    return true;
                }).orElse(false);
    }

    @Transactional
    public void revokeAll(User user) {
        repository.deleteByUser(user);
    }

    public static String hash(String deviceId) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(deviceId.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
