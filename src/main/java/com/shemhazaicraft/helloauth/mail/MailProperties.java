package com.shemhazaicraft.helloauth.mail;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * helloauth.mail.* — which mailer implementation is active and the sender
 * address. mode=outbox records mails in mail_outbox (dev: an admin can open
 * reset/invite links straight from the Account Center); mode=smtp sends via
 * spring.mail.* / JavaMailSender.
 */
@ConfigurationProperties(prefix = "helloauth.mail")
public record MailProperties(
        String mode,
        String from
) {
    public MailProperties {
        mode = mode == null || mode.isBlank() ? "outbox" : mode.toLowerCase();
        from = from == null || from.isBlank() ? "no-reply@helloauth.local" : from;
    }
}
