package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.ChangePasswordRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import com.shemhazaicraft.helloauth.user.User;

@RestController
@RequestMapping("/api/v1/account/password")
public class AccountPasswordController {

    private final AccountService accountService;
    private final AccountPrincipalResolver principalResolver;

    public AccountPasswordController(
            AccountService accountService,
            AccountPrincipalResolver principalResolver
    ) {
        this.accountService = accountService;
        this.principalResolver = principalResolver;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void changePassword(
            @AuthenticationPrincipal Jwt jwt,
            @RequestBody ChangePasswordRequest request
    ) {
        User user = principalResolver.resolve(jwt);
        accountService.changePassword(user, request);
    }
}
