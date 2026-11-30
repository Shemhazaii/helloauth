package com.shemhazaicraft.helloauth.account.dto;

public record ChangePasswordRequest(
        String currentPassword,
        String newPassword
) {
}
