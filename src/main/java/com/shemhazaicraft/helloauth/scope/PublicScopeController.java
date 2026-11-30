
package com.shemhazaicraft.helloauth.scope;

import com.shemhazaicraft.helloauth.admin.scope.ScopeAdminService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * Public scope catalog for the hosted consent screen: names and
 * descriptions only, no usage data.
 */
@RestController
@RequestMapping("/api/v1/public/scopes")
public class PublicScopeController {

    private final ScopeAdminService scopeAdminService;

    public PublicScopeController(ScopeAdminService scopeAdminService) {
        this.scopeAdminService = scopeAdminService;
    }

    public record PublicScope(
            String name,
            String description
    ) {}

    @GetMapping
    public List<PublicScope> listScopes() {
        return scopeAdminService.listScopes().stream()
                .map(scope -> new PublicScope(
                        scope.name(),
                        scope.description()
                ))
                .toList();
    }
}
