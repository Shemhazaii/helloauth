package com.shemhazaicraft.helloauth.admin.user.dto;

import jakarta.validation.constraints.Size;

import java.util.Set;

public record UpdateUserRequest(
        Boolean enabled,

        @Size(min = 1)
        Set<String> roles
) {}
