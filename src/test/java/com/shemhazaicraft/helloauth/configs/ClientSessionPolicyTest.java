package com.shemhazaicraft.helloauth.configs;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guards the session-hardening policy: every seeded client must carry the
 * offline_access scope (SAS only issues refresh tokens when it is present)
 * and explicit token lifetimes.
 */
@SpringBootTest
class ClientSessionPolicyTest {

    @Autowired
    private RegisteredClientRepository registeredClientRepository;

    @Test
    void seededClientsHaveRefreshScopeAndExplicitTokenPolicy() {
        for (String clientId :
                List.of("hello-auth-nextjs", "helloauth-account",
                        "open-webui", "postman")) {

            RegisteredClient client =
                    registeredClientRepository.findByClientId(clientId);
            assertThat(client)
                    .as("seeded client %s", clientId)
                    .isNotNull();

            assertThat(client.getScopes())
                    .as("offline_access on %s", clientId)
                    .contains("offline_access");

            TokenSettings tokens = client.getTokenSettings();
            assertThat(tokens.getAccessTokenTimeToLive())
                    .as("access TTL on %s", clientId)
                    .isEqualTo(Duration.ofMinutes(15));
            assertThat(tokens.getRefreshTokenTimeToLive())
                    .as("refresh TTL on %s", clientId)
                    .isEqualTo(Duration.ofDays(30));
            assertThat(tokens.isReuseRefreshTokens())
                    .as("refresh rotation on %s", clientId)
                    .isFalse();
        }

        // SAS 7 never refreshes public clients on the code flow: the
        // first-party Account Center must be confidential to get sessions.
        RegisteredClient account =
                registeredClientRepository.findByClientId("helloauth-account");
        assertThat(account.getClientAuthenticationMethods())
                .doesNotContain(ClientAuthenticationMethod.NONE)
                .contains(ClientAuthenticationMethod.CLIENT_SECRET_POST);
    }
}
