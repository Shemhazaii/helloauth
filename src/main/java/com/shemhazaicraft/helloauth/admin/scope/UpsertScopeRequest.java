package com.shemhazaicraft.helloauth.admin.scope;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record UpsertScopeRequest(

        @NotBlank
        @Pattern(
                regexp = "^[a-z][a-z0-9_.:/+-]{0,99}$",
                message = "Scope name must start with a lowercase letter and "
                        + "may contain lowercase letters, digits, _ . : / + -"
        )
        String name,

        @Size(max = 300)
        String description
) {}
