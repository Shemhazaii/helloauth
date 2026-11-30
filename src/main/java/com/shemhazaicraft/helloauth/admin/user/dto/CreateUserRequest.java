
package com.shemhazaicraft.helloauth.admin.user.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.Set;

public record CreateUserRequest(
        @NotBlank
        @Size(max = 50)
        String username,

        @NotBlank
        @Email
        @Size(max = 255)
        String email,

        /**
         * Optional: omit to create the user with a random placeholder
         * password and send an invite email instead (set-password link).
         */
        @Size(min = 8, max = 72)
        String password,

        Set<String> roles
) {}
