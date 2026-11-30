package com.shemhazaicraft.helloauth.audit;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.Setter;

import java.time.Instant;

/**
 * One security/admin event. Written by AuditService from authentication
 * events and admin actions; never modified after insert.
 */
@Entity
@Table(
        name = "audit_log",
        indexes = {
                @Index(name = "idx_audit_log_occurred_at", columnList = "occurred_at"),
                @Index(name = "idx_audit_log_event_type", columnList = "event_type")
        }
)
@Getter
@Setter
public class AuditLogEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt;

    /** LOGIN_SUCCESS, LOGIN_FAILURE, PASSWORD_CHANGE, USER_CREATED, ... */
    @Column(name = "event_type", nullable = false, length = 48)
    private String eventType;

    /** SUCCESS or FAILURE */
    @Column(name = "outcome", nullable = false, length = 12)
    private String outcome;

    /** Username (or client_id for client-level events) the event is about. */
    @Column(name = "subject", length = 255)
    private String subject;

    /** Client id the event targeted, when applicable. */
    @Column(name = "client_id", length = 100)
    private String clientId;

    /** Actor who caused the event (admin username for admin actions). */
    @Column(name = "actor", length = 255)
    private String actor;

    @Column(name = "ip", length = 64)
    private String ip;

    /** Browser/app User-Agent for interactive events, truncated. */
    @Column(name = "user_agent", length = 300)
    private String userAgent;

    @Column(name = "detail", length = 1000)
    private String detail;
}
