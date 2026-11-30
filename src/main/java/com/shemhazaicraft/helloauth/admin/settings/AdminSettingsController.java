package com.shemhazaicraft.helloauth.admin.settings;

import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/admin/settings")
public class AdminSettingsController {

    private final AdminSettingsService adminSettingsService;

    public AdminSettingsController(AdminSettingsService adminSettingsService) {
        this.adminSettingsService = adminSettingsService;
    }

    @GetMapping
    public List<AdminSettingsService.SettingResponse> listSettings() {
        return adminSettingsService.listSettings();
    }

    @PutMapping("/{key}")
    public AdminSettingsService.SettingResponse updateSetting(
            @PathVariable String key,
            @Valid @RequestBody AdminSettingsService.UpdateSettingRequest request
    ) {
        return adminSettingsService.updateSetting(key, request.value());
    }
}
