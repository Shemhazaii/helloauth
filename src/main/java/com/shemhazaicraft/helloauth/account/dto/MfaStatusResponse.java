package com.shemhazaicraft.helloauth.account.dto;

public record MfaStatusResponse(
        boolean enabled,
        boolean canEnroll,
        int deviceCount
) {}
