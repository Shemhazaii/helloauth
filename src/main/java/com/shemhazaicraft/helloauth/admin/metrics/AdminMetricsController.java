package com.shemhazaicraft.helloauth.admin.metrics;

import com.shemhazaicraft.helloauth.admin.metrics.dto.MetricsOverviewResponse;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/admin/metrics")
public class AdminMetricsController {

    private final AdminMetricsService adminMetricsService;

    public AdminMetricsController(AdminMetricsService adminMetricsService) {
        this.adminMetricsService = adminMetricsService;
    }

    @GetMapping("/overview")
    public MetricsOverviewResponse overview() {
        return adminMetricsService.overview();
    }
}
