package com.shemhazaicraft.helloauth.mfa;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;

/**
 * FCM HTTP v1 sender, implemented against the service-account JSON so no
 * Firebase SDK is needed. Disabled by default: without
 * {@code helloauth.push.fcm.enabled=true} and a credentials file at
 * {@code helloauth.push.fcm.credentials-path}, sends are logged and
 * dropped — approval still works via the app's polling fallback.
 */
@Component
public class FcmPushNotificationSender implements PushNotificationSender {

    private static final Logger log = LoggerFactory.getLogger(FcmPushNotificationSender.class);

    private final boolean enabled;
    private final Path credentialsPath;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().build();

    public FcmPushNotificationSender(
            @Value("${helloauth.push.fcm.enabled:false}") boolean enabled,
            @Value("${helloauth.push.fcm.credentials-path:}") String credentialsPath
    ) {
        this.enabled = enabled;
        this.credentialsPath = Path.of(credentialsPath);
    }

    @Override
    public void sendLoginRequest(MfaDevice device, MfaPushChallenge challenge) {
        if (!enabled) {
            log.debug("FCM push disabled; skipping login request for challenge {}", challenge.getId());
            return;
        }
        if (device.getPushToken() == null || device.getPushToken().isBlank()) {
            return;
        }
        try {
            JsonNode creds = objectMapper.readTree(Files.readString(credentialsPath));
            String accessToken = exchangeServiceAccountToken(creds);
            String projectId = creds.get("project_id").asText();
            String body = objectMapper.writeValueAsString(Map.of(
                    "message", Map.of(
                            "token", device.getPushToken(),
                            "data", Map.of(
                                    "type", "login_request",
                                    "challengeId", challenge.getId().toString(),
                                    "ip", challenge.getIpAddress() == null ? "" : challenge.getIpAddress()),
                            "notification", Map.of(
                                    "title", "Login request",
                                    "body", "Approve this sign-in from HelloAuth?"))));
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("https://fcm.googleapis.com/v1/projects/" + projectId
                            + "/messages:send"))
                    .header("Authorization", "Bearer " + accessToken)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                log.warn("FCM send failed for challenge {}: HTTP {}", challenge.getId(), response.statusCode());
            }
        } catch (Exception ex) {
            log.warn("FCM push failed for challenge {}: {}", challenge.getId(), ex.getMessage());
        }
    }

    private String exchangeServiceAccountToken(JsonNode creds) throws Exception {
        String header = base64Url(objectMapper.writeValueAsBytes(Map.of(
                "alg", "RS256", "typ", "JWT")));
        long now = Instant.now().getEpochSecond();
        String claims = base64Url(objectMapper.writeValueAsBytes(Map.of(
                "iss", creds.get("client_email").asText(),
                "scope", "https://www.googleapis.com/auth/firebase.messaging",
                "aud", "https://oauth2.googleapis.com/token",
                "iat", now,
                "exp", now + 3600)));
        String signingInput = header + "." + claims;
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(parsePrivateKey(creds.get("private_key").asText()));
        signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String jwt = signingInput + "." + base64Url(signature.sign());

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create("https://oauth2.googleapis.com/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + jwt))
                .build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IllegalStateException("service-account token exchange failed: HTTP "
                    + response.statusCode());
        }
        return objectMapper.readTree(response.body()).get("access_token").asText();
    }

    private PrivateKey parsePrivateKey(String pem) throws Exception {
        String base64 = pem.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s+", "");
        return KeyFactory.getInstance("RSA").generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getDecoder().decode(base64)));
    }

    private String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
