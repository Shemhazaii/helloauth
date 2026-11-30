package com.shemhazaicraft.helloauth.admin.scope;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record UpdateScopeRequest(

        @NotBlank
        @Size(max = 300)
        String description
) {}
