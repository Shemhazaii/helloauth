package com.shemhazaicraft.helloauth.webauthn;

import com.shemhazaicraft.helloauth.account.AccountPrincipalResolver;
import com.shemhazaicraft.helloauth.webauthn.dto.WebAuthnCredentialSummary;
import com.shemhazaicraft.helloauth.webauthn.dto.WebAuthnRegisterRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/account/webauthn")
public class AccountWebAuthnController {

    private final AccountWebAuthnService webAuthnService;
    private final AccountPrincipalResolver principalResolver;

    public AccountWebAuthnController(
            AccountWebAuthnService webAuthnService,
            AccountPrincipalResolver principalResolver
    ) {
        this.webAuthnService = webAuthnService;
        this.principalResolver = principalResolver;
    }

    @PostMapping("/options")
    public PublicKeyCredentialCreationOptions options(@AuthenticationPrincipal Jwt jwt) {
        return webAuthnService.startRegistration(principalResolver.resolve(jwt));
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public WebAuthnCredentialSummary register(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody WebAuthnRegisterRequest request
    ) {
        return webAuthnService.register(principalResolver.resolve(jwt), request);
    }

    @GetMapping
    public List<WebAuthnCredentialSummary> list(@AuthenticationPrincipal Jwt jwt) {
        return webAuthnService.list(principalResolver.resolve(jwt));
    }

    @DeleteMapping("/{credentialId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String credentialId
    ) {
        webAuthnService.revoke(principalResolver.resolve(jwt), credentialId);
    }
}
