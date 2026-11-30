package com.shemhazaicraft.helloauth.mail;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.time.Instant;

/**
 * Sole {@link Mailer}: every mail is queued as a PENDING row in mail_outbox
 * inside the caller's business transaction (transactional outbox). Delivery
 * itself is asynchronous — {@link MailDispatcher} drains the queue in
 * mode=smtp; in mode=outbox the rows stay readable from the Account Center.
 *
 * The queue write is NOT wrapped in try/catch on purpose: it must share the
 * business transaction. A failed insert rolls back the action that triggered
 * it, which is exactly the guarantee an outbox exists for.
 */
@Component
public class QueuedMailer implements Mailer {

    private static final Logger log = LoggerFactory.getLogger(QueuedMailer.class);

    private final MailOutboxRepository mailOutboxRepository;
    private final MailProperties mailProperties;

    public QueuedMailer(
            MailOutboxRepository mailOutboxRepository,
            MailProperties mailProperties
    ) {
        this.mailOutboxRepository = mailOutboxRepository;
        this.mailProperties = mailProperties;
    }

    @Override
    public void send(String to, String subject, String body) {
        MailOutboxEntry entry = new MailOutboxEntry();
        entry.setRecipient(to);
        entry.setSubject(subject);
        entry.setBody(body);
        entry.setStatus(MailOutboxEntry.STATUS_PENDING);
        entry.setNextRetryAt(Instant.now()); // due immediately

        mailOutboxRepository.save(entry);

        log.info("mail queued mode={} to={} subject={}",
                mailProperties.mode(), to, subject);
    }
}
