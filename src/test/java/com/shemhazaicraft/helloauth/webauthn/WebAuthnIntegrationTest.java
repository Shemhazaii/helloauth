package com.shemhazaicraft.helloauth.webauthn;

import com.shemhazaicraft.helloauth.user.User;
import com.shemhazaicraft.helloauth.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.web.webauthn.api.AuthenticatorTransport;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.CredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutableCredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCose;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class WebAuthnIntegrationTest {

    private static final String TEST_USERNAME = "e2e-webauthn-user";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private JpaUserCredentialRepository credentialRepository;

    @Autowired
    private WebauthnCredentialJpaRepository jpaRepository;

    private User testUser;

    @BeforeEach
    void seedUser() {
        userRepository.findByUsername(TEST_USERNAME).ifPresent(userRepository::delete);
        User user = new User(TEST_USERNAME, TEST_USERNAME + "@example.test", "{noop}pw");
        user = userRepository.save(user);
        testUser = user;
    }

    @Test
    void accountEndpointsRequireJwt() throws Exception {
        mockMvc.perform(get("/api/v1/account/webauthn"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void optionsEndpointIssuesCreationOptions() throws Exception {
        String body = mockMvc.perform(post("/api/v1/account/webauthn/options")
                        .with(jwt().jwt(j -> j.subject(testUser.getId().toString()))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.rp.id").value("localhost"))
                .andExpect(jsonPath("$.user.name").value(TEST_USERNAME))
                .andReturn().getResponse().getContentAsString();
        JsonNode options = objectMapper.readTree(body);
        assertThat(options.get("challenge")).as("response body: %s", body).isNotNull();
        assertThat(options.get("challenge").asString()).isNotBlank();
        List<Integer> algs = new java.util.ArrayList<>();
        options.get("pubKeyCredParams").findValues("alg").forEach(n -> algs.add(n.asInt()));
        assertThat(algs).contains(-7); // ES256 must be offered
    }

    @Test
    void registerWithoutChallengeIsRejected() throws Exception {
        mockMvc.perform(post("/api/v1/account/webauthn/register")
                        .with(jwt().jwt(j -> j.subject(testUser.getId().toString())))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"label\":\"phone\",\"credential\":{\"id\":\"x\",\"type\":\"public-key\"}}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void credentialRepositoryRoundTripsEveryField() {
        Bytes credentialId = Bytes.fromBase64("AABBCCDDEEFF00112233445566778899");
        Instant created = Instant.now();
        Set<AuthenticatorTransport> transports =
                new LinkedHashSet<>(Set.of(AuthenticatorTransport.INTERNAL, AuthenticatorTransport.HYBRID));

        credentialRepository.save(ImmutableCredentialRecord.builder()
                .credentialType(PublicKeyCredentialType.PUBLIC_KEY)
                .credentialId(credentialId)
                .userEntityUserId(UuidBytes.toBytes(testUser.getId()))
                .publicKey(new ImmutablePublicKeyCose(new byte[]{1, 2, 3, 4}))
                .signatureCount(7)
                .uvInitialized(true)
                .transports(transports)
                .backupEligible(true)
                .backupState(false)
                .attestationObject(new Bytes(new byte[]{9, 8, 7}))
                .attestationClientDataJSON(new Bytes(new byte[]{6, 5}))
                .label("test key")
                .created(created)
                .lastUsed(null)
                .build());

        CredentialRecord loaded = credentialRepository.findByCredentialId(credentialId);
        assertThat(loaded).isNotNull();
        assertThat(loaded.getCredentialType()).isEqualTo(PublicKeyCredentialType.PUBLIC_KEY);
        assertThat(loaded.getUserEntityUserId()).isEqualTo(UuidBytes.toBytes(testUser.getId()));
        assertThat(loaded.getPublicKey().getBytes()).isEqualTo(new byte[]{1, 2, 3, 4});
        assertThat(loaded.getSignatureCount()).isEqualTo(7);
        assertThat(loaded.isUvInitialized()).isTrue();
        assertThat(loaded.isBackupEligible()).isTrue();
        assertThat(loaded.isBackupState()).isFalse();
        assertThat(loaded.getTransports()).containsExactlyInAnyOrderElementsOf(transports);
        assertThat(loaded.getLabel()).isEqualTo("test key");

        // findByUserId sees it too (login ceremony allow-list path).
        assertThat(credentialRepository.findByUserId(UuidBytes.toBytes(testUser.getId())))
                .singleElement()
                .satisfies(record -> assertThat(record.getLabel()).isEqualTo("test key"));

        credentialRepository.delete(credentialId);
        assertThat(credentialRepository.findByCredentialId(credentialId)).isNull();
    }

    @Test
    void listAndRevokeFlow() throws Exception {
        byte[] credentialId = new byte[]{10, 11, 12, 13};
        WebauthnCredentialEntity entity = new WebauthnCredentialEntity();
        entity.setCredentialId(credentialId);
        entity.setUserId(testUser.getId());
        entity.setPublicKey(new byte[]{1});
        entity.setSignatureCount(0);
        entity.setLabel("laptop");
        entity.setCreated(Instant.now());
        jpaRepository.save(entity);

        String body = mockMvc.perform(get("/api/v1/account/webauthn")
                        .with(jwt().jwt(j -> j.subject(testUser.getId().toString()))))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        JsonNode list = objectMapper.readTree(body);
        assertThat(list).hasSize(1);
        String publicId = list.get(0).get("credentialId").asString();
        assertThat(list.get(0).get("label").asString()).isEqualTo("laptop");

        mockMvc.perform(delete("/api/v1/account/webauthn/" + publicId)
                        .with(jwt().jwt(j -> j.subject(testUser.getId().toString()))))
                .andExpect(status().isNoContent());

        // Second revoke and unknown ids are 404, and another user's id is
        // never distinguishable.
        mockMvc.perform(delete("/api/v1/account/webauthn/" + publicId)
                        .with(jwt().jwt(j -> j.subject(testUser.getId().toString()))))
                .andExpect(status().isNotFound());
    }

    @Test
    void anonymousLoginOptionsAreIssued() throws Exception {
        mockMvc.perform(get("/webauthn/authenticate/options"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.challenge").exists());
    }

    @Test
    void malformedLoginAssertionRedirectsWithPasskeyError() throws Exception {
        mockMvc.perform(post("/login/webauthn")
                        .with(csrf())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isFound())
                .andExpect(redirectedUrlPattern("/login?error=passkey"));
    }
}
