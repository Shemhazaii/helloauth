package com.shemhazaicraft.helloauth.mail;

/**
 * Single abstraction for outbound email. Swapping dev outbox for a real
 * SMTP provider is a config change, never a code change.
 */
public interface Mailer {

    void send(String to, String subject, String body);
}
