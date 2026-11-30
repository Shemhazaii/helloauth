package com.shemhazaicraft.helloauth.configs;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.List;

/**
 * Admin alert configuration. Alerts are triggered from audit events and
 * delivered via the Mailer abstraction (outbox in dev, SMTP in prod)
 * and/or an optional webhook (e.g. ntfy, Discord).
 */
@ConfigurationProperties(prefix = "helloauth.alerts")
public record AlertProperties(
        boolean enabled,
        List<String> adminEmails,
        String webhookUrl,
        Duration cooldownPerRule
) {
}