package com.shemhazaicraft.helloauth.mfa;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Public pairing redemption: the QR code itself is the credential, so this
 * endpoint is permit-all in the /api/v1/mfa/** chain. The code is
 * single-use and short-lived, and redemption additionally requires the
 * account to have MFA enabled.
 */
@RestController
@RequestMapping("/api/v1/mfa/pairing/redeem")
public class MfaPairingRedeemController {

    private final MfaPairingService pairingService;

    public MfaPairingRedeemController(MfaPairingService pairingService) {
        this.pairingService = pairingService;
    }

    public record RedeemRequest(String code, String deviceSecret, String deviceName) {
    }

    @PostMapping
    public MfaPairingService.RedeemResult redeem(@RequestBody RedeemRequest request) {
        return pairingService.redeem(request.code(), request.deviceSecret(), request.deviceName());
    }
}
