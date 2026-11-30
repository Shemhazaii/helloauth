
package com.shemhazaicraft.helloauth.admin.client;

import com.shemhazaicraft.helloauth.admin.client.dto.ClientAdminResponse;
import com.shemhazaicraft.helloauth.admin.client.dto.CreateClientRequest;
import com.shemhazaicraft.helloauth.admin.client.dto.UpdateClientRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;

@RestController
@RequestMapping("/api/v1/admin/clients")
public class ClientAdminController {

    private final ClientAdminService clientAdminService;

    public ClientAdminController(ClientAdminService clientAdminService) {
        this.clientAdminService = clientAdminService;
    }

    @GetMapping
    public List<ClientAdminResponse> getClients() {
        return clientAdminService.findClients();
    }

    @GetMapping("/{clientId}")
    public ClientAdminResponse getClient(@PathVariable String clientId) {
        return clientAdminService.findClientByClientId(clientId);
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public ClientAdminResponse createClient(
            @Valid @RequestBody CreateClientRequest request
    ) {
        return clientAdminService.createClient(request);
    }

    @PutMapping("/{clientId}")
    public ClientAdminResponse updateClient(
            @PathVariable String clientId,
            @Valid @RequestBody UpdateClientRequest request
    ) {
        return clientAdminService.updateClient(clientId, request);
    }

    @DeleteMapping("/{clientId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteClient(@PathVariable String clientId) {
        clientAdminService.deleteClient(clientId);
    }

    @PostMapping("/{clientId}/logo")
    public ClientAdminResponse uploadLogo(
            @PathVariable String clientId,
            @RequestPart("file") MultipartFile file
    ) {
        return clientAdminService.uploadLogo(clientId, file);
    }

    @DeleteMapping("/{clientId}/logo")
    public ClientAdminResponse deleteLogo(@PathVariable String clientId) {
        return clientAdminService.deleteLogo(clientId);
    }
}
