
package com.shemhazaicraft.helloauth.admin.client;

import com.shemhazaicraft.helloauth.storage.ObjectStorageService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Public display metadata for registered clients, consumed by the
 * hosted consent screen. Exposes only what the consent screen shows
 * anyway: name and logo. Secrets and settings are never included.
 */
@RestController
@RequestMapping("/api/v1/public/clients")
public class PublicClientController {

    private final RegisteredClientRepository registeredClientRepository;
    private final ClientLogoService clientLogoService;
    private final ObjectStorageService objectStorageService;
    private final String publicBaseUrl;

    public PublicClientController(
            RegisteredClientRepository registeredClientRepository,
            ClientLogoService clientLogoService,
            ObjectStorageService objectStorageService,
            @Value("${helloauth.public-base-url}") String publicBaseUrl
    ) {
        this.registeredClientRepository = registeredClientRepository;
        this.clientLogoService = clientLogoService;
        this.objectStorageService = objectStorageService;
        this.publicBaseUrl = publicBaseUrl.replaceAll("/+$", "");
    }

    public record ClientDisplayResponse(
            String clientId,
            String clientName,
            String logoUrl
    ) {}

    @GetMapping("/{clientId}")
    public ClientDisplayResponse getClient(@PathVariable String clientId) {
        RegisteredClient client = findClient(clientId);

        String logoUrl = clientLogoService.hasLogo(client)
                ? publicBaseUrl + "/api/v1/public/clients/" + clientId + "/logo"
                : null;

        return new ClientDisplayResponse(
                client.getClientId(),
                client.getClientName(),
                logoUrl
        );
    }

    @GetMapping("/{clientId}/logo")
    public ResponseEntity<Void> getClientLogo(@PathVariable String clientId) {
        RegisteredClient client = findClient(clientId);

        String objectKey = clientLogoService.logoObjectKey(client);

        if (objectKey == null) {
            throw new ResponseStatusException(
                    HttpStatus.NOT_FOUND,
                    "Client logo not found"
            );
        }

        String downloadUrl = objectStorageService.generateDownloadUrl(objectKey);

        return ResponseEntity.status(HttpStatus.FOUND)
                .header(HttpHeaders.LOCATION, downloadUrl)
                .build();
    }

    private RegisteredClient findClient(String clientId) {
        RegisteredClient client =
                registeredClientRepository.findByClientId(clientId);

        if (client == null) {
            throw new ResponseStatusException(
                    HttpStatus.NOT_FOUND,
                    "Client not found"
            );
        }

        return client;
    }
}
