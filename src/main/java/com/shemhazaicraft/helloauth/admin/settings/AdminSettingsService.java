package com.shemhazaicraft.helloauth.admin.settings;

import com.shemhazaicraft.helloauth.audit.AuditService;
import com.shemhazaicraft.helloauth.settings.SettingsService;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Registry of the settings an admin may change at runtime, with the
 * current value resolved from the SettingsService store. Unknown keys are
 * rejected: this API only exposes vetted settings, never arbitrary KV.
 */
@Service
public class AdminSettingsService {

    public record SettingDefinition(
            String key,
            String description,
            String defaultValue,
            List<String> allowedValues
    ) {}

    public record SettingResponse(
            String key,
            String value,
            String description,
            String defaultValue,
            List<String> allowedValues
    ) {}

    public record UpdateSettingRequest(String value) {}

    private static final Map<String, SettingDefinition> KNOWN;

    static {
        KNOWN = new LinkedHashMap<>();
        KNOWN.put(SettingsService.LOGIN_IDENTIFIER_POLICY, new SettingDefinition(
                SettingsService.LOGIN_IDENTIFIER_POLICY,
                "Which identifier the login form accepts: 'username', 'email', or 'both'. "
                        + "Usernames are always matched first when both could apply.",
                "username",
                List.of("username", "email", "both")
        ));
    }

    private final SettingsService settingsService;
    private final AuditService auditService;

    public AdminSettingsService(SettingsService settingsService, AuditService auditService) {
        this.settingsService = settingsService;
        this.auditService = auditService;
    }

    public List<SettingResponse> listSettings() {
        return KNOWN.values().stream()
                .map(def -> new SettingResponse(
                        def.key(),
                        settingsService.get(def.key(), def.defaultValue()),
                        def.description(),
                        def.defaultValue(),
                        def.allowedValues()
                ))
                .toList();
    }

    @Transactional
    public SettingResponse updateSetting(String key, String rawValue) {
        SettingDefinition def = KNOWN.get(key);
        if (def == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown setting: " + key);
        }
        if (rawValue == null || rawValue.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "value is required");
        }

        String value = rawValue.trim().toLowerCase(Locale.ROOT);
        if (def.allowedValues() != null && !def.allowedValues().contains(value)) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Invalid value for " + key + ": expected one of " + def.allowedValues()
            );
        }

        String previous = settingsService.get(def.key(), def.defaultValue());
        if (value.equals(previous)) {
            return toResponse(def, value);
        }

        settingsService.set(def.key(), value);

        auditService.record(
                AuditService.SETTING_UPDATED,
                AuditService.SUCCESS,
                def.key(),
                null,
                previous + " -> " + value
        );

        return toResponse(def, value);
    }

    private SettingResponse toResponse(SettingDefinition def, String value) {
        return new SettingResponse(
                def.key(), value, def.description(), def.defaultValue(), def.allowedValues());
    }
}
