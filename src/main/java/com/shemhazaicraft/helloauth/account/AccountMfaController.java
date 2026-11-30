package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.MfaCodeRequest;
import com.shemhazaicraft.helloauth.account.dto.MfaEnrollmentResponse;
import com.shemhazaicraft.helloauth.account.dto.MfaRecoveryCodesResponse;
import com.shemhazaicraft.helloauth.account.dto.MfaStatusResponse;
import com.shemhazaicraft.helloauth.user.User;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/account/mfa")
public class AccountMfaController {

    private final AccountMfaService mfaService;
    private final AccountPrincipalResolver principalResolver;

    public AccountMfaController(
            AccountMfaService mfaService,
            AccountPrincipalResolver principalResolver
    ) {
        this.mfaService = mfaService;
        this.principalResolver = principalResolver;
    }

    @GetMapping("/status")
    public MfaStatusResponse status(@AuthenticationPrincipal Jwt jwt) {
        return mfaService.status(principalResolver.resolve(jwt));
    }

    @PostMapping("/enroll")
    public MfaEnrollmentResponse startEnrollment(@AuthenticationPrincipal Jwt jwt) {
        return mfaService.startEnrollment(principalResolver.resolve(jwt));
    }

    @PostMapping("/enroll/confirm")
    public MfaRecoveryCodesResponse confirmEnrollment(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody MfaCodeRequest request
    ) {
        return mfaService.confirmEnrollment(principalResolver.resolve(jwt), request.code());
    }

    @PostMapping("/disable")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void disable(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody MfaCodeRequest request
    ) {
        mfaService.disable(principalResolver.resolve(jwt), request.code());
    }

    @PostMapping("/recovery-codes/regenerate")
    public MfaRecoveryCodesResponse regenerate(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody MfaCodeRequest request
    ) {
        return mfaService.regenerateRecoveryCodes(principalResolver.resolve(jwt), request.code());
    }
}
