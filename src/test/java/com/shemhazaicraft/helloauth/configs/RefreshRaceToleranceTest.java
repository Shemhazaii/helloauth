package com.shemhazaicraft.helloauth.configs;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Guard for the refresh-race tolerance (the "session gosong" fix): with
 * rotating single-use refresh tokens, a duplicate refresh submit used to
 * strand every loser copy in permanent invalid_grant loops. Inside the
 * grace window a consumed token must resolve back to its authorization;
 * outside it, strict single-use behavior returns.
 */
@SpringBootTest
class RefreshRaceToleranceTest {

    @Autowired
    private OAuth2AuthorizationService authorizationService;

    @Autowired
    private RegisteredClientRepository registeredClientRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void consumedRefreshToken_replaysWithinGrace_andDiesAfterWindow() {
        RegisteredClient client =
                registeredClientRepository.findByClientId("helloauth-account");
        assertThat(client).isNotNull();

        String rt1 = "race-rt-1-" + System.nanoTime();
        String rt2 = "race-rt-2-" + System.nanoTime();
        Instant now = Instant.now();

        OAuth2Authorization rotatedOut = OAuth2Authorization.withRegisteredClient(client)
                .principalName("race-canary")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .token(new OAuth2RefreshToken(rt1, now, now.plus(Duration.ofDays(30))))
                .build();
        authorizationService.save(rotatedOut);

        // Rotation of the SAME authorization: the store now only knows rt2.
        OAuth2Authorization rotated = OAuth2Authorization.withRegisteredClient(client)
                .id(rotatedOut.getId())
                .principalName("race-canary")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .token(new OAuth2RefreshToken(rt2, now, now.plus(Duration.ofDays(30))))
                .build();
        authorizationService.save(rotated);

        try {
            assertThat(authorizationService.findByToken(rt2, OAuth2TokenType.REFRESH_TOKEN))
                    .as("current token resolves normally").isNotNull();

            // Race loser: rt1 was consumed seconds ago — must still resolve
            // to the same authorization so the provider can rotate again.
            OAuth2Authorization replayed =
                    authorizationService.findByToken(rt1, OAuth2TokenType.REFRESH_TOKEN);
            assertThat(replayed)
                    .as("consumed-within-grace token replays to its authorization")
                    .isNotNull();
            assertThat(replayed.getId()).isEqualTo(rotatedOut.getId());
            assertThat(replayed.getRefreshToken()).isNotNull();
            assertThat(replayed.getRefreshToken().getToken().getTokenValue()).isEqualTo(rt2);

            // Age the journal entry past the window: strict single-use returns.
            jdbcTemplate.update(
                    "UPDATE refresh_reuse_journal SET consumed_at = now() - interval '10 minutes' "
                            + "WHERE token_value = ?", rt1);
            assertThat(authorizationService.findByToken(rt1, OAuth2TokenType.REFRESH_TOKEN))
                    .as("stale reuse stays rejected")
                    .isNull();
        } finally {
            authorizationService.remove(authorizationService
                    .findById(rotatedOut.getId()));
            jdbcTemplate.update(
                    "DELETE FROM refresh_reuse_journal WHERE token_value IN (?, ?)", rt1, rt2);
        }
    }
}
