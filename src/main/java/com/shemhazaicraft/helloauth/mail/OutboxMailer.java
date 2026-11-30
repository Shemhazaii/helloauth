package com.shemhazaicraft.helloauth.mail;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Dev-mode mailer: every "sent" mail is logged and stored in mail_outbox so
 * admins can open reset/invite links from the Account Center without SMTP.
 * Sending never throws — mail delivery must not fail the business action
 * that triggered it.
 */
@Component
@ConditionalOnProperty(
        prefix = "helloauth.mail",
        name = "mode",
        havingValue = "outbox",
        matchIfMissing = true
)
public class OutboxMailer implements Mailer {

    private static final Logger log = LoggerFactory.getLogger(OutboxMailer.class);

    private final MailOutboxRepository mailOutboxRepository;
    private final MailProperties mailProperties;

    public OutboxMailer(
            MailOutboxRepository mailOutboxRepository,
            MailProperties mailProperties
    ) {
        this.mailOutboxRepository = mailOutboxRepository;
        this.mailProperties = mailProperties;
    }

    @Override
    public void send(String to, String subject, String body) {
        log.info("mail (outbox mode) from={} to={} subject={}",
                mailProperties.from(), to, subject);

        try {
            MailOutboxEntry entry = new MailOutboxEntry();
            entry.setRecipient(to);
            entry.setSubject(subject);
            entry.setBody(body);
            mailOutboxRepository.save(entry);
        } catch (RuntimeException ex) {
            log.error("outbox mail write failed to={}: {}", to, ex.getMessage());
        }
    }
}
