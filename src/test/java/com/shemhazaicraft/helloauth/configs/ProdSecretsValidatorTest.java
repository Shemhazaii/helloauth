package com.shemhazaicraft.helloauth.configs;

import com.shemhazaicraft.helloauth.storage.StorageProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ProdSecretsValidatorTest {

    private static final String STRONG_SECRET =
            "Zm9yLWEgZm9ydHktdHdvLWNoYXJhY3Rlci1sb25nLXJhbmRvbQ==";

    private static StorageProperties goodStorage() {
        return new StorageProperties(
                "https://storage.example.com", "", "key", "secret", "helloauth");
    }

    private static MfaProperties mfaWithCookieSecret(String secret) {
        return new MfaProperties(
                true, "", 6, 30, 1, 1, 8, 16,
                true, Duration.ofDays(30), "HELLOAUTH_MFA", secret, 5,
                java.util.Base64.getEncoder().encodeToString(new byte[32]));
    }

    private static WebAuthnProperties goodWebAuthn() {
        return new WebAuthnProperties("example.com", "HelloAuth", java.util.List.of());
    }

    private static MockEnvironment goodEnvironment() {
        MockEnvironment env = new MockEnvironment();
        env.setProperty("spring.datasource.username", "authserver");
        env.setProperty("spring.datasource.password", "s3nsible-passphrase");
        env.setProperty("spring.security.oauth2.authorizationserver.issuer", "https://auth.example.com");
        env.setProperty("helloauth.public-base-url", "https://auth.example.com");
        env.setProperty("helloauth.web-login-url", "https://app.example.com/login");
        env.setProperty("helloauth.web-mfa-url", "https://app.example.com/mfa");
        env.setProperty("helloauth.web-home-url", "https://account.example.com");
        env.setProperty("helloauth.clients.account-center.client-secret", "fresh-random-ac-secret");
        env.setProperty("helloauth.clients.open-webui.client-secret", "fresh-random-owui-secret");
        return env;
    }

    @Test
    void acceptsStrongSecrets() {
        assertThatCode(() -> new ProdSecretsValidator(
                mfaWithCookieSecret(STRONG_SECRET), goodStorage(), goodWebAuthn(), goodEnvironment()))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsUnsetRequiredEnvKeys() {
        MockEnvironment env = goodEnvironment();
        env.setProperty("spring.datasource.username", "${DB_USERNAME}");
        env.setProperty("helloauth.web-home-url", "");

        assertThatThrownBy(() -> new ProdSecretsValidator(
                mfaWithCookieSecret(STRONG_SECRET), goodStorage(), goodWebAuthn(), env))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("spring.datasource.username")
                .hasMessageContaining("unset environment variable")
                .hasMessageContaining("helloauth.web-home-url");
    }

    @Test
    void rejectsDevDefaultClientSecrets() {
        MockEnvironment env = goodEnvironment();
        env.setProperty("helloauth.clients.account-center.client-secret",
                RegisteredClientConfig.DEV_ACCOUNT_CLIENT_SECRET);

        assertThatThrownBy(() -> new ProdSecretsValidator(
                mfaWithCookieSecret(STRONG_SECRET), goodStorage(), goodWebAuthn(), env))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("well-known development value");
    }

    @Test
    void rejectsMissingCookieSecret() {
        assertThatThrownBy(() -> new ProdSecretsValidator(
                mfaWithCookieSecret(""), goodStorage(), goodWebAuthn(), goodEnvironment()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("cookie-secret");
    }

    @Test
    void rejectsDevPlaceholderCookieSecret() {
        assertThatThrownBy(() -> new ProdSecretsValidator(
                mfaWithCookieSecret("dev-mfa-cookie-secret-change-in-prod"),
                goodStorage(), goodWebAuthn(), goodEnvironment()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("well-known development value");

        assertThatThrownBy(() -> new ProdSecretsValidator(
                mfaWithCookieSecret("REPLACE_WITH_SECURE_RANDOM_VALUE"),
                goodStorage(), goodWebAuthn(), goodEnvironment()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("well-known development value");
    }

    @Test
    void rejectsShortCookieSecret() {
        assertThatThrownBy(() -> new ProdSecretsValidator(
                mfaWithCookieSecret("too-short"), goodStorage(), goodWebAuthn(), goodEnvironment()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 32 characters");
    }

    @Test
    void rejectsBlankStorageConfig() {
        assertThatThrownBy(() -> new ProdSecretsValidator(
                mfaWithCookieSecret(STRONG_SECRET),
                new StorageProperties("", "", "", "", null), goodWebAuthn(), goodEnvironment()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("STORAGE_URL")
                .hasMessageContaining("STORAGE_ACCESS_KEY")
                .hasMessageContaining("STORAGE_SECRET_KEY")
                .hasMessageContaining("STORAGE_BUCKET");
    }

    @Test
    void rejectsMissingRpId() {
        assertThatThrownBy(() -> new ProdSecretsValidator(
                mfaWithCookieSecret(STRONG_SECRET), goodStorage(),
                new WebAuthnProperties("", "HelloAuth", java.util.List.of()),
                goodEnvironment()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("HELLOAUTH_WEBAUTHN_RP_ID");
    }
}
