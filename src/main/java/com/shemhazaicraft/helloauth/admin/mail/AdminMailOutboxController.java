package com.shemhazaicraft.helloauth.admin.mail;

import com.shemhazaicraft.helloauth.mail.MailOutboxRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.UUID;

/**
 * Dev-mode visibility into what the outbox mailer "sent": lets admins open
 * reset/invite links without SMTP. Guarded by the ROLE_ADMIN rule on
 * /api/v1/admin/**.
 */
@RestController
@RequestMapping("/api/v1/admin/outbox")
public class AdminMailOutboxController {

    private final MailOutboxRepository mailOutboxRepository;

    public AdminMailOutboxController(MailOutboxRepository mailOutboxRepository) {
        this.mailOutboxRepository = mailOutboxRepository;
    }

    public record OutboxEntry(
            UUID id,
            String recipient,
            String subject,
            String body,
            Instant sentAt
    ) {
    }

    @GetMapping
    public Page<OutboxEntry> list(
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size
    ) {
        if (page < 0) {
            throw new IllegalArgumentException("Page must not be negative");
        }
        if (size < 1 || size > 100) {
            throw new IllegalArgumentException("Size must be between 1 and 100");
        }

        return mailOutboxRepository
                .findAllByOrderBySentAtDesc(PageRequest.of(page, size))
                .map(entry -> new OutboxEntry(
                        entry.getId(),
                        entry.getRecipient(),
                        entry.getSubject(),
                        entry.getBody(),
                        entry.getSentAt()
                ));
    }
}
