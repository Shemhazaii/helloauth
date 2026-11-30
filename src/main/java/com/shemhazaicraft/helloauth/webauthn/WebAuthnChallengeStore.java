package com.shemhazaicraft.helloauth.webauthn;

import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Holds creation options between the challenge request and the registration
 * POST for Bearer-authenticated (stateless) account calls — the stock
 * repository is session-backed and the account chain has no session.
 * Single node: same assumption as the login lockout / settings caches.
 */
@Component
public class WebAuthnChallengeStore {

    private static final Duration TTL = Duration.ofMinutes(5);

    private record Entry(PublicKeyCredentialCreationOptions options, Instant expiresAt) {
    }

    private final ConcurrentHashMap<UUID, Entry> entries = new ConcurrentHashMap<>();

    public void put(UUID userId, PublicKeyCredentialCreationOptions options) {
        entries.put(userId, new Entry(options, Instant.now().plus(TTL)));
        // Opportunistic sweep; the map is tiny (one entry per in-flight
        // enrollment) so no scheduler is warranted.
        Instant now = Instant.now();
        entries.entrySet().removeIf(e -> e.getValue().expiresAt().isBefore(now));
    }

    public PublicKeyCredentialCreationOptions consume(UUID userId) {
        Entry entry = entries.remove(userId);
        if (entry == null || entry.expiresAt().isBefore(Instant.now())) {
            return null;
        }
        return entry.options();
    }
}
