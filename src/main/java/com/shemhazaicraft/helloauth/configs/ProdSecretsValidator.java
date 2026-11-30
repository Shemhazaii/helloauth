package com.shemhazaicraft.helloauth.configs;

import com.shemhazaicraft.helloauth.storage.StorageProperties;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import org.springframework.util.PlaceholderResolutionException;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Prod fail-fast: the prod profile references secrets as env
 * placeholders, but Boot forwards unresolved ${...} literals to the
 * binding (verified: postgres received the literal "${DB_USERNAME}"),
 * so a missing variable is NOT reliably a startup error on its own.
 * This validator inspects every required property itself and refuses
 * to start when one is unset, left at an unresolved placeholder, or
 * still at a well-known development value that lives in this repo.
 *
 * Runs at bean-initialization time, before the app serves a request.
 */
@Component
@Profile("prod")
public class ProdSecretsValidator {

    private static final Set<String> KNOWN_INSECURE = Set.of(
            "REPLACE_WITH_SECURE_RANDOM_VALUE",
            "dev-mfa-cookie-secret-change-in-prod",
            RegisteredClientConfig.DEV_ACCOUNT_CLIENT_SECRET,
            RegisteredClientConfig.DEV_OPENWEBUI_CLIENT_SECRET
    );

    /** Env-backed properties that must be present and resolved in prod. */
    private static final List<String> REQUIRED_KEYS = List.of(
            "spring.datasource.username",
            "spring.datasource.password",
            "spring.security.oauth2.authorizationserver.issuer",
            "helloauth.public-base-url",
            "helloauth.web-login-url",
            "helloauth.web-mfa-url",
            "helloauth.web-home-url",
            "helloauth.clients.account-center.client-secret",
            "helloauth.clients.open-webui.client-secret"
    );

    public ProdSecretsValidator(MfaProperties mfaProperties,
                                StorageProperties storageProperties,
                                WebAuthnProperties webAuthnProperties,
                                Environment environment) {
        List<String> problems = new ArrayList<>();

        for (String key : REQUIRED_KEYS) {
            String value;
            try {
                value = environment.getProperty(key, "");
            } catch (PlaceholderResolutionException ex) {
                problems.add(key + " references an unset environment variable ("
                        + ex.getMessage() + ")");
                continue;
            }
            requireResolved(value, key, problems);
        }
        for (String key : List.of(
                "helloauth.clients.account-center.client-secret",
                "helloauth.clients.open-webui.client-secret")) {
            try {
                String value = environment.getProperty(key, "");
                if (KNOWN_INSECURE.contains(value)) {
                    problems.add(key + " is a well-known development value; set a new secret");
                }
            } catch (PlaceholderResolutionException ex) {
                // Already reported by the pass above.
            }
        }

        checkSecret(mfaProperties.cookieSecret(),
                "helloauth.security.mfa.cookie-secret (HELLOAUTH_MFA_COOKIE_SECRET)",
                32, problems);

        // Passkeys are useless-but-silent without an RP id: every ceremony
        // would fail in the browser. Refuse to start instead.
        requireNonBlank(webAuthnProperties.rpId(),
                "helloauth.webauthn.rp-id (HELLOAUTH_WEBAUTHN_RP_ID)", problems);

        if (mfaProperties.rememberDeviceEnabled()
                && (mfaProperties.cookieName() == null
                    || mfaProperties.cookieName().isBlank())) {
            problems.add("helloauth.security.mfa.cookie-name must be set "
                    + "when remember-device is enabled");
        }

        // Reachable even though the env defaults exist: catch empty-string
        // storage credentials that would silently break logo uploads.
        requireNonBlank(storageProperties.url(), "storage.url (STORAGE_URL)", problems);
        requireNonBlank(storageProperties.accessKey(), "storage.access-key (STORAGE_ACCESS_KEY)", problems);
        requireNonBlank(storageProperties.secretKey(), "storage.secret-key (STORAGE_SECRET_KEY)", problems);
        requireNonBlank(storageProperties.bucketName(), "storage.bucket-name (STORAGE_BUCKET)", problems);

        if (!problems.isEmpty()) {
            throw new IllegalStateException(
                    "Refusing to start in prod with insecure configuration:"
                            + problems.stream().map(p -> "\n  - " + p).reduce("", String::concat));
        }
    }

    private void checkSecret(String value, String name, int minLength, List<String> problems) {
        if (value == null || value.isBlank() || value.contains("${")) {
            problems.add(name + " must be set");
        } else if (KNOWN_INSECURE.contains(value)) {
            problems.add(name + " is a well-known development value; generate a new one");
        } else if (value.length() < minLength) {
            problems.add(name + " must be at least " + minLength + " characters");
        }
    }

    private void requireNonBlank(String value, String name, List<String> problems) {
        if (value == null || value.isBlank()) {
            problems.add(name + " must be set");
        }
    }

    private void requireResolved(String value, String key, List<String> problems) {
        if (value == null || value.isBlank()) {
            problems.add(key + " must be set (missing environment variable?)");
        } else if (value.contains("${")) {
            problems.add(key + " contains an unresolved placeholder: " + value);
        }
    }
}
