package com.shemhazaicraft.helloauth.settings;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.Map;

/**
 * Storage + read cache for runtime system settings. Login paths read
 * these on every authentication, so reads are served from an in-memory
 * snapshot that is rebuilt lazily and invalidated on every write.
 */
@Service
public class SettingsService {

    public static final String LOGIN_IDENTIFIER_POLICY = "login.identifier-policy";

    private final SystemSettingRepository repository;

    private volatile Map<String, String> cache;

    public SettingsService(SystemSettingRepository repository) {
        this.repository = repository;
    }

    /** Current value, or {@code defaultValue} when unset (fresh install). */
    public String get(String key, String defaultValue) {
        return snapshot().getOrDefault(key, defaultValue);
    }

    public LoginIdentifierPolicy loginIdentifierPolicy() {
        return LoginIdentifierPolicy.fromString(
                get(LOGIN_IDENTIFIER_POLICY, "username"));
    }

    /** Snapshot of all stored rows (not the known-keys defaults). */
    public Map<String, String> allStored() {
        return Map.copyOf(snapshot());
    }

    @Transactional
    public void set(String key, String value) {
        SystemSetting setting = repository.findById(key).orElseGet(() -> {
            SystemSetting fresh = new SystemSetting();
            fresh.setSettingKey(key);
            return fresh;
        });
        setting.setSettingValue(value);
        repository.saveAndFlush(setting);
        cache = null;
    }

    /** Restores the built-in default by deleting the override row. */
    @Transactional
    public void clear(String key) {
        repository.deleteById(key);
        cache = null;
    }

    private Map<String, String> snapshot() {
        Map<String, String> current = cache;
        if (current == null) {
            Map<String, String> loaded = new HashMap<>();
            for (SystemSetting setting : repository.findAll()) {
                loaded.put(setting.getSettingKey(), setting.getSettingValue());
            }
            current = Map.copyOf(loaded);
            cache = current;
        }
        return current;
    }
}
