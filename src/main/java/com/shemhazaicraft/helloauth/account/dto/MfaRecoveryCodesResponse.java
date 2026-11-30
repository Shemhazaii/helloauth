package com.shemhazaicraft.helloauth.account.dto;

import java.util.List;

public record MfaRecoveryCodesResponse(
        List<String> codes
) {
}
