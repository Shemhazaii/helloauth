package com.shemhazaicraft.helloauth.controllers;

import com.shemhazaicraft.helloauth.settings.SettingsService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Locale;
import java.util.Map;

/**
 * Unauthenticated settings the login UI needs to render itself correctly.
 * Only explicitly whitelisted keys are exposed here — never the full store.
 */
@RestController
@RequestMapping("/api/v1/public/settings")
public class PublicSettingsController {

    private final SettingsService settingsService;

    public PublicSettingsController(SettingsService settingsService) {
        this.settingsService = settingsService;
    }

    @GetMapping
    public Map<String, String> publicSettings() {
        return Map.of(
                "loginIdentifierPolicy",
                settingsService.loginIdentifierPolicy().name().toLowerCase(Locale.ROOT)
        );
    }
}
