package com.shemhazaicraft.helloauth.mfa;

import com.shemhazaicraft.helloauth.account.AccountPrincipalResolver;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/mfa/devices")
public class MfaDeviceController {

    private final MfaDeviceService devices;
    private final AccountPrincipalResolver principalResolver;

    public MfaDeviceController(MfaDeviceService devices,
                                AccountPrincipalResolver principalResolver) {
        this.devices = devices;
        this.principalResolver = principalResolver;
    }

    public record RegisterRequest(String deviceSecret, String deviceName, String pushToken) {
    }

    public record DeviceResponse(UUID id, String deviceName, String platform,
                                  String createdAt, String lastSeenAt) {
    }

    private static DeviceResponse toResponse(MfaDevice device) {
        return new DeviceResponse(device.getId(), device.getDeviceName(), device.getPlatform(),
                device.getCreatedAt().toString(),
                device.getLastSeenAt() == null ? null : device.getLastSeenAt().toString());
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public DeviceResponse register(@AuthenticationPrincipal Jwt jwt,
                                   @RequestBody RegisterRequest request) {
        User user = principalResolver.resolve(jwt);
        return toResponse(devices.register(user, request.deviceSecret(),
                request.deviceName(), request.pushToken()));
    }

    @GetMapping
    public List<DeviceResponse> list(@AuthenticationPrincipal Jwt jwt) {
        return devices.listActive(principalResolver.resolve(jwt)).stream()
                .map(MfaDeviceController::toResponse).toList();
    }

    @PutMapping("/{deviceId}/push-token")
    public void updatePushToken(@AuthenticationPrincipal Jwt jwt,
                                @PathVariable UUID deviceId,
                                @RequestBody RegisterRequest request) {
        devices.updatePushToken(principalResolver.resolve(jwt), deviceId, request.pushToken());
    }

    @DeleteMapping("/{deviceId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID deviceId) {
        devices.revoke(principalResolver.resolve(jwt), deviceId);
    }
}
