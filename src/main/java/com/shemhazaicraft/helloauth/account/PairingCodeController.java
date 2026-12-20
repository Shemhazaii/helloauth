package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.mfa.MfaPairingService;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/account/mfa/pairing-codes")
public class PairingCodeController {

    private final MfaPairingService pairingService;
    private final AccountPrincipalResolver principalResolver;

    public PairingCodeController(MfaPairingService pairingService,
                                  AccountPrincipalResolver principalResolver) {
        this.pairingService = pairingService;
        this.principalResolver = principalResolver;
    }

    @PostMapping
    public MfaPairingService.PairingCodeResult generate(@AuthenticationPrincipal Jwt jwt) {
        User user = principalResolver.resolve(jwt);
        return pairingService.generate(user);
    }
}
