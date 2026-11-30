
package com.shemhazaicraft.helloauth.admin.client;

import com.shemhazaicraft.helloauth.storage.ImageTypeDetector;
import com.shemhazaicraft.helloauth.storage.ObjectStorageService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.UUID;

/**
 * Owns the client logo: image bytes live in object storage (MinIO),
 * the object key is persisted inside RegisteredClient clientSettings
 * under {@link #LOGO_KEY_SETTING}. The stored key is never a URL, so
 * presigned-URL expiry is a non-issue: display endpoints resolve a
 * fresh presigned redirect at read time (same pattern as avatars).
 */
@Slf4j
@Service
public class ClientLogoService {

    public static final String LOGO_KEY_SETTING =
            "settings" + ".client" + "." + "logo-key";

    private static final long MAX_FILE_SIZE = 2 * 1024 * 1024;

    private final ObjectStorageService objectStorageService;
    private final RegisteredClientRepository registeredClientRepository;

    public ClientLogoService(
            ObjectStorageService objectStorageService,
            RegisteredClientRepository registeredClientRepository
    ) {
        this.objectStorageService = objectStorageService;
        this.registeredClientRepository = registeredClientRepository;
    }

    @Transactional
    public RegisteredClient uploadLogo(RegisteredClient client, MultipartFile file) {

        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Logo file is required"
            );
        }

        if (file.getSize() > MAX_FILE_SIZE) {
            throw new ResponseStatusException(
                    HttpStatus.CONTENT_TOO_LARGE,
                    "Logo must not exceed 2 MB"
            );
        }

        byte[] content;

        try {
            content = file.getBytes();
        } catch (IOException e) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Unable to read uploaded image",
                    e
            );
        }

        ImageTypeDetector.ImageType imageType = ImageTypeDetector.detect(content);

        if (imageType == null) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Only JPEG, PNG, and WebP images are supported"
            );
        }

        String objectKey = "logos/%s/%s.%s".formatted(
                client.getClientId(),
                UUID.randomUUID(),
                imageType.extension()
        );

        try {
            objectStorageService.upload(
                    objectKey,
                    new ByteArrayInputStream(content),
                    content.length,
                    imageType.contentType()
            );
        } catch (RuntimeException e) {
            throw new ResponseStatusException(
                    HttpStatus.INTERNAL_SERVER_ERROR,
                    "Failed to upload client logo",
                    e
            );
        }

        String previousKey = logoObjectKey(client);

        RegisteredClient updated = RegisteredClient.from(client)
                .clientSettings(
                        ClientSettings.withSettings(
                                        client.getClientSettings().getSettings()
                                )
                                .setting(LOGO_KEY_SETTING, objectKey)
                                .build()
                )
                .build();

        registeredClientRepository.save(updated);

        if (isOwnedLogo(client, previousKey)) {
            deleteAfterCommit(previousKey);
        }

        return updated;
    }

    @Transactional
    public RegisteredClient deleteLogo(RegisteredClient client) {

        String previousKey = logoObjectKey(client);

        if (previousKey == null) {
            return client;
        }

        RegisteredClient updated = RegisteredClient.from(client)
                .clientSettings(
                        ClientSettings.withSettings(
                                        client.getClientSettings().getSettings()
                                )
                                .settings(settings -> settings.remove(LOGO_KEY_SETTING))
                                .build()
                )
                .build();

        registeredClientRepository.save(updated);

        if (isOwnedLogo(client, previousKey)) {
            deleteAfterCommit(previousKey);
        }

        return updated;
    }

    public String logoObjectKey(RegisteredClient client) {
        Object value = client.getClientSettings().getSetting(LOGO_KEY_SETTING);
        return value instanceof String key && !key.isBlank() ? key : null;
    }

    public boolean hasLogo(RegisteredClient client) {
        return logoObjectKey(client) != null;
    }

    /** Best-effort cleanup of storage objects belonging to a deleted client. */
    public void deleteLogoObjects(RegisteredClient client) {
        String key = logoObjectKey(client);

        if (!isOwnedLogo(client, key)) {
            return;
        }

        try {
            objectStorageService.delete(key);
        } catch (RuntimeException e) {
            log.warn("Failed to delete client logo: {}", key, e);
        }
    }

    private boolean isOwnedLogo(RegisteredClient client, String objectKey) {
        return objectKey != null
                && objectKey.startsWith("logos/" + client.getClientId() + "/");
    }

    private void deleteAfterCommit(String objectKey) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            log.warn("Transaction synchronization is unavailable; old logo was not deleted: {}", objectKey);
            return;
        }

        TransactionSynchronizationManager.registerSynchronization(
                new TransactionSynchronization() {
                    @Override
                    public void afterCommit() {
                        try {
                            objectStorageService.delete(objectKey);
                        } catch (RuntimeException e) {
                            log.warn("Failed to delete previous client logo: {}", objectKey, e);
                        }
                    }
                }
        );
    }
}
