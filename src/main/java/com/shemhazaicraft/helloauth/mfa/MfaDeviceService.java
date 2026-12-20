package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.user.User;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Paired authenticator devices. Registration is JWT-authenticated (the
 * app pairs via the normal OAuth flow first); approval requests then
 * additionally require the per-device secret.
 */
@Service
public class MfaDeviceService {

    private final MfaDeviceRepository repository;

    public MfaDeviceService(MfaDeviceRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public MfaDevice register(User user, String deviceSecret, String deviceName,
                              String pushToken) {
        MfaDevice device = repository.findByDeviceSecretHash(MfaPushService.hash(deviceSecret))
                .filter(existing -> existing.getUser().getId().equals(user.getId()))
                .orElseGet(() -> new MfaDevice(user, MfaPushService.hash(deviceSecret),
                        deviceName == null || deviceName.isBlank() ? "Android device" : deviceName));
        device.setPushToken(pushToken);
        device.setLastSeenAt(Instant.now());
        if (device.getRevokedAt() != null) {
            device.setRevokedAt(null);
        }
        return repository.save(device);
    }

    public List<MfaDevice> listActive(User user) {
        return repository.findByUserAndRevokedAtIsNullOrderByCreatedAtDesc(user);
    }

    @Transactional
    public void updatePushToken(User user, UUID deviceId, String pushToken) {
        MfaDevice device = repository.findById(deviceId)
                .filter(d -> d.getUser().getId().equals(user.getId()) && d.isActive())
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "Device not found"));
        device.setPushToken(pushToken);
        device.setLastSeenAt(Instant.now());
        repository.save(device);
    }

    @Transactional
    public void revoke(User user, UUID deviceId) {
        MfaDevice device = repository.findById(deviceId)
                .filter(d -> d.getUser().getId().equals(user.getId()) && d.isActive())
                .orElseThrow(() -> new ResponseStatusException(
                        HttpStatus.NOT_FOUND, "Device not found"));
        device.setRevokedAt(Instant.now());
        repository.save(device);
    }
}
