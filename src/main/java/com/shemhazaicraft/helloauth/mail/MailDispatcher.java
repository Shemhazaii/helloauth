package com.shemhazaicraft.helloauth.mail;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.data.domain.PageRequest;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;

/**
 * Drains the transactional outbox in mode=smtp: each due PENDING row is
 * handed to JavaMailSender OUTSIDE any long-lived transaction, then its
 * status is written back. Failures are retried with exponential backoff
 * (backoffBase * 2^(attempts-1)) until maxAttempts, then FAILED — visible
 * and manually retryable from the Account Center.
 *
 * Single-node assumption (documented project-wide): the default
 * single-threaded scheduler never overlaps runs, so no claim/lock is needed.
 */
@Component
@ConditionalOnProperty(
        prefix = "helloauth.mail",
        name = "mode",
        havingValue = "smtp"
)
public class MailDispatcher {

    private static final Logger log = LoggerFactory.getLogger(MailDispatcher.class);

    private final MailOutboxRepository mailOutboxRepository;
    private final JavaMailSender javaMailSender;
    private final MailProperties mailProperties;

    public MailDispatcher(
            MailOutboxRepository mailOutboxRepository,
            JavaMailSender javaMailSender,
            MailProperties mailProperties
    ) {
        this.mailOutboxRepository = mailOutboxRepository;
        this.javaMailSender = javaMailSender;
        this.mailProperties = mailProperties;
    }

    @Scheduled(
            fixedDelayString = "${helloauth.mail.dispatch.interval:PT5S}",
            initialDelayString = "${helloauth.mail.dispatch.interval:PT5S}"
    )
    public void drainDueMails() {
        drain();
    }

    /** Package-visible so integration tests can drive one deterministic pass. */
    void drain() {
        MailProperties.Dispatch dispatch = mailProperties.dispatch();

        List<MailOutboxEntry> due =
                mailOutboxRepository
                        .findByStatusAndNextRetryAtLessThanEqualOrderBySentAtAsc(
                                MailOutboxEntry.STATUS_PENDING,
                                Instant.now(),
                                PageRequest.of(0, dispatch.batchSize()));

        for (MailOutboxEntry entry : due) {
            attempt(entry, dispatch);
        }
    }

    private void attempt(MailOutboxEntry entry, MailProperties.Dispatch dispatch) {
        entry.setAttempts(entry.getAttempts() + 1);

        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(mailProperties.from());
            message.setTo(entry.getRecipient());
            message.setSubject(entry.getSubject());
            message.setText(entry.getBody());
            javaMailSender.send(message);

            entry.setStatus(MailOutboxEntry.STATUS_SENT);
            entry.setLastError(null);
            mailOutboxRepository.save(entry);
        } catch (RuntimeException ex) {
            String reason = truncate(ex.getMessage());
            entry.setLastError(reason);

            if (entry.getAttempts() >= dispatch.maxAttempts()) {
                entry.setStatus(MailOutboxEntry.STATUS_FAILED);
                log.error("mail permanently failed id={} to={} attempts={}: {}",
                        entry.getId(), entry.getRecipient(), entry.getAttempts(), reason);
            } else {
                long backoffSeconds =
                        dispatch.backoffBase().getSeconds() * (1L << (entry.getAttempts() - 1));
                entry.setNextRetryAt(Instant.now().plusSeconds(backoffSeconds));
                log.warn("mail send failed id={} to={} attempt={}: {} (retry in {}s)",
                        entry.getId(), entry.getRecipient(), entry.getAttempts(),
                        reason, backoffSeconds);
            }
            mailOutboxRepository.save(entry);
        }
    }

    private static String truncate(String message) {
        if (message == null || message.isBlank()) {
            return "unknown SMTP error";
        }
        return message.length() <= 500 ? message : message.substring(0, 500);
    }
}
