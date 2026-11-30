package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.AccountConsentResponse;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/account/consents")
public class AccountConsentController {

    private final AccountConsentService consentService;
    private final AccountPrincipalResolver principalResolver;

    public AccountConsentController(
            AccountConsentService consentService,
            AccountPrincipalResolver principalResolver
    ) {
        this.consentService = consentService;
        this.principalResolver = principalResolver;
    }

    @GetMapping
    public List<AccountConsentResponse> list(@AuthenticationPrincipal Jwt jwt) {
        User user = principalResolver.resolve(jwt);
        return consentService.listConsents(user.getUsername());
    }

    @DeleteMapping("/{clientId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String clientId
    ) {
        User user = principalResolver.resolve(jwt);
        consentService.revokeConsent(user.getUsername(), clientId);
    }
}
