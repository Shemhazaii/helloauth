package com.shemhazaicraft.helloauth.mail;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * helloauth.mail.* — mail pipeline configuration.
 *
 * Every send is queued into mail_outbox by the caller's business
 * transaction (transactional outbox): if the business action rolls back the
 * mail vanishes with it, and if the mail row commits the delivery is
 * guaranteed to be attempted later, even across restarts.
 *
 * mode=outbox (dev default): rows stay PENDING; admins read reset/invite
 * links straight from the Account Center and no SMTP is attempted.
 * mode=smtp: the {@link MailDispatcher} drains the queue via spring.mail.*
 * with exponential backoff until SENT or FAILED.
 */
@ConfigurationProperties(prefix = "helloauth.mail")
public record MailProperties(
        String mode,
        String from,
        Dispatch dispatch
) {
    public MailProperties {
        mode = mode == null || mode.isBlank() ? "outbox" : mode.toLowerCase();
        from = from == null || from.isBlank() ? "no-reply@helloauth.local" : from;
        dispatch = dispatch == null ? new Dispatch(null, null, null, null) : dispatch;
    }

    public record Dispatch(
            Duration interval,
            Integer batchSize,
            Integer maxAttempts,
            Duration backoffBase
    ) {
        public Dispatch {
            interval = interval == null ? Duration.ofSeconds(5) : interval;
            batchSize = batchSize == null || batchSize < 1 ? 20 : batchSize;
            maxAttempts = maxAttempts == null || maxAttempts < 1 ? 5 : maxAttempts;
            backoffBase = backoffBase == null ? Duration.ofSeconds(30) : backoffBase;
        }
    }
}
