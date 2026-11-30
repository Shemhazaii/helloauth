package com.shemhazaicraft.helloauth.mail;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

/**
 * Real SMTP mailer. Activate with helloauth.mail.mode=smtp plus standard
 * spring.mail.* settings (host, port, username, password).
 */
@Component
@ConditionalOnProperty(
        prefix = "helloauth.mail",
        name = "mode",
        havingValue = "smtp"
)
public class SmtpMailer implements Mailer {

    private static final Logger log = LoggerFactory.getLogger(SmtpMailer.class);

    private final JavaMailSender javaMailSender;
    private final MailProperties mailProperties;

    public SmtpMailer(JavaMailSender javaMailSender, MailProperties mailProperties) {
        this.javaMailSender = javaMailSender;
        this.mailProperties = mailProperties;
    }

    @Override
    public void send(String to, String subject, String body) {
        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(mailProperties.from());
            message.setTo(to);
            message.setSubject(subject);
            message.setText(body);
            javaMailSender.send(message);
        } catch (RuntimeException ex) {
            // Delivery failure must not fail the reset/invite request;
            // it is visible in the audit trail and this log line.
            log.error("smtp mail send failed to={}: {}", to, ex.getMessage());
        }
    }
}
