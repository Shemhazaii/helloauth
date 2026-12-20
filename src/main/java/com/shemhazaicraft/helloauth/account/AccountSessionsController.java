package com.shemhazaicraft.helloauth.account;

import com.shemhazaicraft.helloauth.account.dto.AccountSessionResponse;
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
@RequestMapping("/api/v1/account/sessions")
public class AccountSessionsController {

    private final AccountSessionsService sessionsService;
    private final AccountPrincipalResolver principalResolver;

    public AccountSessionsController(
            AccountSessionsService sessionsService,
            AccountPrincipalResolver principalResolver
    ) {
        this.sessionsService = sessionsService;
        this.principalResolver = principalResolver;
    }

    @GetMapping
    public List<AccountSessionResponse> list(@AuthenticationPrincipal Jwt jwt) {
        User user = principalResolver.resolve(jwt);
        return sessionsService.listSessions(user.getUsername(), jwt.getAudience());
    }

    @DeleteMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revokeAll(@AuthenticationPrincipal Jwt jwt) {
        sessionsService.revokeAllSessions(principalResolver.resolve(jwt).getUsername());
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id
    ) {
        User user = principalResolver.resolve(jwt);
        sessionsService.revokeSession(user.getUsername(), id);
    }
}
