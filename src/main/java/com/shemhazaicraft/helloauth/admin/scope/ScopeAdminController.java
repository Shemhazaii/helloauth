package com.shemhazaicraft.helloauth.admin.scope;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/admin/scopes")
public class ScopeAdminController {

    private final ScopeAdminService scopeAdminService;

    public ScopeAdminController(ScopeAdminService scopeAdminService) {
        this.scopeAdminService = scopeAdminService;
    }

    @GetMapping
    public List<ScopeAdminResponse> listScopes() {
        return scopeAdminService.listScopes();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public ScopeAdminResponse createScope(
            @Valid @RequestBody UpsertScopeRequest request
    ) {
        return scopeAdminService.createScope(request);
    }

    @PutMapping("/{name}")
    public ScopeAdminResponse updateScope(
            @PathVariable String name,
            @Valid @RequestBody UpdateScopeRequest request
    ) {
        return scopeAdminService.updateScope(name, request);
    }

    @DeleteMapping("/{name}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteScope(@PathVariable String name) {
        scopeAdminService.deleteScope(name);
    }
}
