package com.shemhazaicraft.helloauth.admin.audit.dto;

import com.shemhazaicraft.helloauth.audit.AuditLogEntry;

import java.time.Instant;

public record AuditEntryResponse(
        Long id,
        Instant occurredAt,
        String eventType,
        String outcome,
        String subject,
        String clientId,
        String actor,
        String ip,
        String userAgent,
        String detail
) {

    public static AuditEntryResponse from(AuditLogEntry entry) {
        return new AuditEntryResponse(
                entry.getId(),
                entry.getOccurredAt(),
                entry.getEventType(),
                entry.getOutcome(),
                entry.getSubject(),
                entry.getClientId(),
                entry.getActor(),
                entry.getIp(),
                entry.getUserAgent(),
                entry.getDetail()
        );
    }
}
