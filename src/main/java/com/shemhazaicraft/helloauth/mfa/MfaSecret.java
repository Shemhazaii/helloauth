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
 * One TOTP secret per authenticator device. The {@code secret} column holds
 * AES-256-GCM ciphertext (see {@link MfaSecretCipher}), never plaintext.
 * {@code confirmed=false} rows are pending enrollments awaiting a live code;
 * verification only ever considers confirmed rows.
 */
@Entity
@Table(name = "mfa_secrets")
@Getter
@Setter
public class MfaSecret {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "secret", nullable = false, length = 256)
    private String secret;

    @Column(name = "label", length = 100)
    private String label;

    @Column(name = "confirmed", nullable = false)
    private boolean confirmed;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    public MfaSecret() {
    }

    public MfaSecret(User user, String encryptedSecret, String label) {
        this.user = user;
        this.secret = encryptedSecret;
        this.label = label;
        this.confirmed = false;
    }
}
