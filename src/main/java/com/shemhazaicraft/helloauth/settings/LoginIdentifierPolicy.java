package com.shemhazaicraft.helloauth.settings;

/**
 * Which identifier the login form accepts. Usernames are always checked
 * first; email lookup is only enabled under EMAIL and BOTH, so the
 * username/email cross-collision (user A's email == user B's username)
 * resolves deterministically to the username owner.
 */
public enum LoginIdentifierPolicy {

    USERNAME,
    EMAIL,
    BOTH;

    /** Unknown/blank values fall back to the historical default. */
    public static LoginIdentifierPolicy fromString(String raw) {
        if (raw == null || raw.isBlank()) {
            return USERNAME;
        }
        try {
            return valueOf(raw.trim().toUpperCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException ex) {
            return USERNAME;
        }
    }
}
