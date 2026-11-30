package com.shemhazaicraft.helloauth.alerts;

import com.shemhazaicraft.helloauth.audit.AuditLogEntry;
import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.configs.AlertProperties;
import com.shemhazaicraft.helloauth.mail.Mailer;
import com.shemhazaicraft.helloauth.user.UserRepository;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Evaluates audit events against alert rules and dispatches notifications
 * via Mailer and/or webhook. Rules use a per-rule cooldown to prevent
 * notification spam.
 */
@Service
public class AlertService {

    private static final Logger log = LoggerFactory.getLogger(AlertService.class);

    private final AlertProperties properties;
    private final Mailer mailer;
    private final UserRepository userRepository;

    /** lastSent[ruleKey] = Instant; ruleKey = "ruleName:subjectOrIp" */
    private final ConcurrentMap<String, Instant> lastSent = new ConcurrentHashMap<>();

    public AlertService(AlertProperties properties, Mailer mailer, UserRepository userRepository) {
        this.properties = properties;
        this.mailer = mailer;
        this.userRepository = userRepository;
    }

    /**
     * Called from AuditService.record() for every audit event. Evaluates all
     * rules and dispatches matching alerts.
     */
    public void onAuditEvent(AuditLogEntry entry) {
        if (!properties.enabled()) {
            return;
        }

        // Rule: IP_THROTTLED (blocked by per-IP throttle filter)
        if (AuditService.LOGIN_THROTTLED.equals(entry.getEventType())) {
            evalAndDispatch("ip-throttled", entry.getIp(), entry);
        }

        // Rule: ACCOUNT_LOCKED (derived from LOGIN_FAILURE causing lockout)
        // Note: the lockout decision is made in UserDetailsServiceImpl; we
        // fire a separate audit event USER_LOCKED from there.
        if ("USER_LOCKED".equals(entry.getEventType())) {
            evalAndDispatch("account-locked", entry.getSubject(), entry);
        }

        // Rule: MFA_FAILURE (invalid TOTP / recovery code attempts)
        if (AuditService.MFA_FAILURE.equals(entry.getEventType())) {
            evalAndDispatch("mfa-failure", entry.getSubject(), entry);
        }

        // Rule: ADMIN_LOGIN_SUCCESS (subject must actually hold ROLE_ADMIN;
        // subject is a username, NOT a role name — comparing it to "ROLE_ADMIN"
        // silently disabled this rule)
        if (AuditService.LOGIN_SUCCESS.equals(entry.getEventType()) &&
                isAdminSubject(entry.getSubject())) {
            evalAndDispatch("admin-login-success", entry.getSubject(), entry);
        }

        // Rule: ADMIN_LOGIN_FAILURE burst (counted in AuditService but
        // easier: fire ADMIN_LOGIN_FAILURE_BURST when failure count exceeds
        // threshold; done in LoginLockoutService on lock decision)
    }

    private boolean isAdminSubject(String username) {
        if (username == null || username.isBlank()) {
            return false;
        }
        return userRepository.findByUsername(username)
                .filter(u -> u.getRoles().stream()
                        .anyMatch(r -> "ADMIN".equals(r.getName())))
                .isPresent();
    }

    private void evalAndDispatch(String ruleName, String key, AuditLogEntry entry) {
        if (key == null || key.isBlank()) {
            return;
        }
        String ruleKey = ruleName + ":" + key;
        Instant now = Instant.now();
        Instant last = lastSent.get(ruleKey);
        if (last != null && now.isBefore(last.plus(properties.cooldownPerRule()))) {
            return; // cooldown active
        }
        lastSent.put(ruleKey, now);

        String subject = buildSubject(ruleName, entry);
        String body = buildBody(ruleName, entry);

        if (properties.adminEmails() != null && !properties.adminEmails().isEmpty()) {
            for (String to : properties.adminEmails()) {
                if (to != null && !to.isBlank()) {
                    mailer.send(to.trim(), subject, body);
                }
            }
        }

        if (properties.webhookUrl() != null && !properties.webhookUrl().isBlank()) {
            dispatchWebhook(ruleName, entry, subject);
        }
    }

    private String buildSubject(String ruleName, AuditLogEntry entry) {
        return "[helloauth alert] " + ruleName + " — " + entry.getSubject();
    }

    private String buildBody(String ruleName, AuditLogEntry entry) {
        StringBuilder sb = new StringBuilder();
        sb.append("Rule: ").append(ruleName).append("\n");
        sb.append("Time: ").append(entry.getOccurredAt()).append("\n");
        sb.append("Subject: ").append(entry.getSubject()).append("\n");
        sb.append("Actor: ").append(entry.getActor()).append("\n");
        sb.append("Client: ").append(entry.getClientId()).append("\n");
        sb.append("IP: ").append(entry.getIp()).append("\n");
        sb.append("User-Agent: ").append(entry.getUserAgent()).append("\n");
        sb.append("Detail: ").append(entry.getDetail()).append("\n");
        return sb.toString();
    }

    private void dispatchWebhook(String ruleName, AuditLogEntry entry, String subject) {
        try {
            var client = java.net.http.HttpClient.newHttpClient();
            String json = """
                    {
                        "rule": "%s",
                        "time": "%s",
                        "subject": "%s",
                        "actor": "%s",
                        "client": "%s",
                        "ip": "%s",
                        "userAgent": "%s",
                        "detail": "%s"
                    }
                    """.formatted(
                    escapeJson(ruleName),
                    escapeJson(entry.getOccurredAt().toString()),
                    escapeJson(entry.getSubject()),
                    escapeJson(entry.getActor()),
                    escapeJson(entry.getClientId()),
                    escapeJson(entry.getIp()),
                    escapeJson(entry.getUserAgent()),
                    escapeJson(entry.getDetail())
            );
            var request = java.net.http.HttpRequest.newBuilder()
                    .uri(java.net.URI.create(properties.webhookUrl()))
                    .header("Content-Type", "application/json")
                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(json))
                    .build();
            client.sendAsync(request, java.net.http.HttpResponse.BodyHandlers.discarding())
                    .exceptionally(ex -> {
                        log.warn("webhook dispatch failed for {}: {}", ruleName, ex.getMessage());
                        return null;
                    });
        } catch (Exception ex) {
            log.warn("webhook setup failed for {}: {}", ruleName, ex.getMessage());
        }
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }

    @PostConstruct
    void logConfig() {
        log.info("AlertService enabled={}, adminEmails={}, webhook={}, cooldown={}",
                properties.enabled(),
                properties.adminEmails(),
                properties.webhookUrl() != null ? "configured" : "none",
                properties.cooldownPerRule());
    }
}