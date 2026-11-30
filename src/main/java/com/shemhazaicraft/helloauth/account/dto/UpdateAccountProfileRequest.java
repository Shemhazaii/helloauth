package com.shemhazaicraft.helloauth.account.dto;

/**
 * Self-service profile update. Username is deliberately NOT editable:
 * it is the SAS principal_name key inside oauth2_authorization(_consent),
 * so renaming would orphan every existing grant/consent row.
 */
public record UpdateAccountProfileRequest(
        String email
) {
}
