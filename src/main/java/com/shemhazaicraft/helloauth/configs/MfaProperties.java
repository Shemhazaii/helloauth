package com.shemhazaicraft.helloauth.configs;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

/**
 * MFA (TOTP) configuration. The login-side challenge applies to every
 * enrolled user; enforce-role additionally gates WHO may enroll.
 */
@ConfigurationProperties(prefix = "helloauth.security.mfa")
public record MfaProperties(
        boolean enabled,
        String enforceRole,
        int codeLength,
        int timeStep,
        int allowedPastSteps,
        int allowedFutureSteps,
        int recoveryCodeCount,
        int recoveryCodeLength,
        boolean rememberDeviceEnabled,
        Duration rememberDeviceTtl,
        String cookieName,
        String cookieSecret,
        int maxCodeAttempts,
        /** Base64-encoded 32-byte AES-256 key for encrypting TOTP secrets at rest. */
        String encryptionKey
) {}