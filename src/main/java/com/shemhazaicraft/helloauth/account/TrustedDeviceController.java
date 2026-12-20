package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.TrustedDeviceResponse;
import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.mfa.TrustedDevice;
import com.shemhazaicraft.helloauth.mfa.TrustedDeviceService;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.UUID;

/**
 * Server-side trusted devices ("remember this device"): list the active
 * ones and revoke them. Revoking a device invalidates its cookie at once,
 * even before the cookie's max-age runs out.
 */
@RestController
@RequestMapping("/api/v1/account/mfa/devices")
public class TrustedDeviceController {

    private final TrustedDeviceService trustedDevices;
    private final AccountPrincipalResolver principalResolver;
    private final AuditService auditService;

    public TrustedDeviceController(
            TrustedDeviceService trustedDevices,
            AccountPrincipalResolver principalResolver,
            AuditService auditService
    ) {
        this.trustedDevices = trustedDevices;
        this.principalResolver = principalResolver;
        this.auditService = auditService;
    }

    @GetMapping
    public List<TrustedDeviceResponse> list(@AuthenticationPrincipal Jwt jwt) {
        User user = principalResolver.resolve(jwt);
        return trustedDevices.listActive(user).stream()
                .map(device -> new TrustedDeviceResponse(
                        device.getId(), device.getUserAgent(), device.getIpAddress(),
                        device.getCreatedAt(), device.getExpiresAt()))
                .toList();
    }

    @DeleteMapping("/{deviceId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID deviceId) {
        User user = principalResolver.resolve(jwt);
        if (!trustedDevices.revoke(user, deviceId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Trusted device not found");
        }
        auditService.record(
                AuditService.TRUSTED_DEVICE_REVOKED, AuditService.SUCCESS,
                user.getUsername(), null, "Trusted device revoked: " + deviceId);
    }

    @PostMapping("/revoke-all")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revokeAll(@AuthenticationPrincipal Jwt jwt) {
        User user = principalResolver.resolve(jwt);
        trustedDevices.revokeAll(user);
        auditService.record(
                AuditService.TRUSTED_DEVICE_REVOKED, AuditService.SUCCESS,
                user.getUsername(), null, "All trusted devices revoked");
    }
}
