package com.shemhazaicraft.helloauth.account.dto;

public record MfaEnrollmentResponse(
        String secret,
        String otpauthUri,
        String qrDataUri
) {
}
