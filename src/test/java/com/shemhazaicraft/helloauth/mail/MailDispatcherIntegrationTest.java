package com.shemhazaicraft.helloauth.mail;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.mail.MailSendException;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.TestPropertySource;

import java.time.Instant;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;

/**
 * Transactional-outbox semantics: every send is queued PENDING; in
 * mode=smtp the dispatcher drains with backoff, honours maxAttempts, and
 * leaves FAILED rows for the admin retry endpoint. mode=outbox (dev) must
 * not register a dispatcher at all.
 */
@SpringBootTest
@TestPropertySource(properties = {
        "helloauth.mail.mode=smtp",
        "spring.mail.host=localhost",
        "management.health.mail.enabled=false",
        "helloauth.mail.dispatch.max-attempts=2",
        "helloauth.mail.dispatch.backoff-base=PT1H"
})
class MailDispatcherIntegrationTest {

    @Autowired private Mailer mailer;
    @Autowired private MailOutboxRepository repository;
    @Autowired private MailDispatcher dispatcher;
    @Autowired private ApplicationContext context;

    @MockitoBean private org.springframework.mail.javamail.JavaMailSender javaMailSender;

    private String uniqueSuffix() {
        return "mail-it-" + System.nanoTime();
    }

    private MailOutboxEntry queueMail(String suffix) {
        mailer.send(suffix + "@example.com", "subject " + suffix, "body " + suffix);
        return repository.findAll().stream()
                .filter(e -> e.getRecipient().equals(suffix + "@example.com"))
                .findFirst()
                .orElseThrow();
    }

    @Test
    void queuedMailStartsPendingAndDispatcherMarksSent() {
        String suffix = uniqueSuffix();
        MailOutboxEntry entry = queueMail(suffix);

        assertThat(entry.getStatus()).isEqualTo(MailOutboxEntry.STATUS_PENDING);
        assertThat(entry.getAttempts()).isZero();

        dispatcher.drain();

        MailOutboxEntry after = repository.findById(entry.getId()).orElseThrow();
        assertThat(after.getStatus()).isEqualTo(MailOutboxEntry.STATUS_SENT);
        assertThat(after.getAttempts()).isEqualTo(1);
        // The shared dev DB may hold stale PENDING rows from other suites;
        // drain() processes them too, so verify delivery happened at all and
        // assert OUR row individually above.
        verify(javaMailSender, org.mockito.Mockito.atLeastOnce())
                .send(org.mockito.ArgumentMatchers.any(
                        org.springframework.mail.SimpleMailMessage.class));
    }

    @Test
    void smtpFailureBacksOffThenStaysPending() {
        doThrow(new MailSendException("smtp down"))
                .when(javaMailSender).send(org.mockito.ArgumentMatchers.any(
                        org.springframework.mail.SimpleMailMessage.class));

        String suffix = uniqueSuffix();
        MailOutboxEntry entry = queueMail(suffix);

        dispatcher.drain();

        MailOutboxEntry after = repository.findById(entry.getId()).orElseThrow();
        assertThat(after.getStatus()).isEqualTo(MailOutboxEntry.STATUS_PENDING);
        assertThat(after.getAttempts()).isEqualTo(1);
        // backoff-base is PT1H in this context: next attempt far in the future,
        // so a second immediate drain must NOT pick it up.
        assertThat(after.getNextRetryAt()).isAfter(Instant.now());
        assertThat(after.getLastError()).contains("smtp down");

        dispatcher.drain();
        assertThat(repository.findById(entry.getId()).orElseThrow().getAttempts())
                .isEqualTo(1);
    }

    @Test
    void maxAttemptsExhaustionMarksFailed() {
        doThrow(new MailSendException("smtp still down"))
                .when(javaMailSender).send(org.mockito.ArgumentMatchers.any(
                        org.springframework.mail.SimpleMailMessage.class));

        String suffix = uniqueSuffix();
        MailOutboxEntry entry = queueMail(suffix);

        dispatcher.drain(); // attempt 1 -> backoff
        entry = repository.findById(entry.getId()).orElseThrow();
        entry.setNextRetryAt(Instant.now().minusSeconds(1)); // skip backoff window
        repository.save(entry);

        dispatcher.drain(); // attempt 2 == max-attempts -> FAILED

        MailOutboxEntry after = repository.findById(entry.getId()).orElseThrow();
        assertThat(after.getStatus()).isEqualTo(MailOutboxEntry.STATUS_FAILED);
        assertThat(after.getAttempts()).isEqualTo(2);
    }

    @Test
    void queuedMailerIsTheOnlyMailerImplementation() {
        assertThat(context.getBean(Mailer.class)).isInstanceOf(QueuedMailer.class);
        assertThat(context.getBeanNamesForType(MailDispatcher.class)).hasSize(1);
    }
}
