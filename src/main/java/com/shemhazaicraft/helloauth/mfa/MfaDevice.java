package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.user.User;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;

import java.time.Instant;
import java.util.UUID;

/**
 * A paired authenticator app install. Only the SHA-256 hash of the
 * per-device secret is stored — the raw secret lives only in the app's
 * encrypted storage, and approval requests must present it, so a stolen
 * push token alone cannot approve logins.
 */
@Entity
@Table(name = "mfa_devices")
@Getter
@Setter
public class MfaDevice {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "device_name", length = 100)
    private String deviceName;

    @Column(name = "device_secret_hash", nullable = false, unique = true, length = 64)
    private String deviceSecretHash;

    @Column(name = "push_token", length = 512)
    private String pushToken;

    @Column(name = "platform", nullable = false, length = 20)
    private String platform = "android";

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "last_seen_at")
    private Instant lastSeenAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    public MfaDevice() {
    }

    public MfaDevice(User user, String deviceSecretHash, String deviceName) {
        this.user = user;
        this.deviceSecretHash = deviceSecretHash;
        this.deviceName = deviceName;
    }

    public boolean isActive() {
        return revokedAt == null;
    }
}
