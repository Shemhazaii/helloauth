package com.shemhazaicraft.helloauth.scope;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
        name = "scope_catalog",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_scope_catalog_name", columnNames = "name")
        }
)
@Getter
@Setter
public class ScopeCatalog {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(nullable = false, length = 100)
    private String name;

    @Column(length = 300)
    private String description;

    /**
     * Built-in scopes (openid, profile, email) cannot be deleted;
     * their descriptions stay editable.
     */
    @Column(nullable = false)
    private boolean builtin = false;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public ScopeCatalog() {
    }

    public ScopeCatalog(String name, String description, boolean builtin) {
        this.name = name;
        this.description = description;
        this.builtin = builtin;
    }
}
