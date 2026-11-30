package com.shemhazaicraft.helloauth.admin.mail;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.mail.MailOutboxEntry;
import com.shemhazaicraft.helloauth.mail.MailOutboxRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

/**
 * Queue visibility for mail_outbox: in dev mode (mode=outbox) admins open
 * reset/invite links straight from here; in mode=smtp the same view shows
 * delivery state (PENDING/SENT/FAILED, attempts, last error) and FAILED or
 * SENT rows can be re-queued for another delivery pass.
 * Guarded by the ROLE_ADMIN rule on /api/v1/admin/**.
 */
@RestController
@RequestMapping("/api/v1/admin/outbox")
public class AdminMailOutboxController {

    private static final Set<String> FILTERABLE_STATUSES = Set.of(
            MailOutboxEntry.STATUS_PENDING,
            MailOutboxEntry.STATUS_SENT,
            MailOutboxEntry.STATUS_FAILED
    );

    private final MailOutboxRepository mailOutboxRepository;
    private final AuditService auditService;

    public AdminMailOutboxController(
            MailOutboxRepository mailOutboxRepository,
            AuditService auditService
    ) {
        this.mailOutboxRepository = mailOutboxRepository;
        this.auditService = auditService;
    }

    public record OutboxEntry(
            UUID id,
            String recipient,
            String subject,
            String body,
            Instant sentAt,
            String status,
            int attempts,
            Instant nextRetryAt,
            String lastError
    ) {
    }

    @GetMapping
    public Page<OutboxEntry> list(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size,
            @RequestParam(required = false) String status
    ) {
        if (page < 0) {
            throw new IllegalArgumentException("Page must not be negative");
        }
        if (size < 1 || size > 100) {
            throw new IllegalArgumentException("Size must be between 1 and 100");
        }

        var pageable = PageRequest.of(page, size);
        Page<MailOutboxEntry> entries = status == null || status.isBlank()
                ? mailOutboxRepository.findAllByOrderBySentAtDesc(pageable)
                : mailOutboxRepository.findByStatusOrderBySentAtDesc(
                        normalizeStatus(status), pageable);

        return entries.map(AdminMailOutboxController::toEntry);
    }

    @PostMapping("/{id}/retry")
    public OutboxEntry retry(@PathVariable UUID id) {
        MailOutboxEntry entry = mailOutboxRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Outbox entry not found"));

        if (MailOutboxEntry.STATUS_PENDING.equals(entry.getStatus())) {
            throw new IllegalArgumentException("Entry is already queued for delivery");
        }

        entry.setStatus(MailOutboxEntry.STATUS_PENDING);
        entry.setAttempts(0);
        entry.setNextRetryAt(Instant.now());
        entry.setLastError(null);
        mailOutboxRepository.save(entry);

        auditService.record(
                AuditService.MAIL_RETRIED,
                AuditService.SUCCESS,
                entry.getRecipient(),
                null,
                "re-queued outbox mail " + entry.getId()
        );

        return toEntry(entry);
    }

    private static String normalizeStatus(String status) {
        String normalized = status.trim().toUpperCase();
        if (!FILTERABLE_STATUSES.contains(normalized)) {
            throw new IllegalArgumentException(
                    "Status must be one of " + FILTERABLE_STATUSES);
        }
        return normalized;
    }

    private static OutboxEntry toEntry(MailOutboxEntry entry) {
        return new OutboxEntry(
                entry.getId(),
                entry.getRecipient(),
                entry.getSubject(),
                entry.getBody(),
                entry.getSentAt(),
                entry.getStatus(),
                entry.getAttempts(),
                entry.getNextRetryAt(),
                entry.getLastError()
        );
    }
}
