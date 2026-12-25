package com.phishshield.controller;

import com.phishshield.dto.AdminOverview;
import com.phishshield.dto.ScanSummary;
import com.phishshield.service.DashboardService;
import com.phishshield.service.ScanService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/** Admin-only endpoints. Access is checked by AuthInterceptor (/api/admin/** needs the ADMIN role). */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final DashboardService dashboardService;
    private final ScanService scanService;

    public AdminController(DashboardService dashboardService, ScanService scanService) {
        this.dashboardService = dashboardService;
        this.scanService = scanService;
    }

    @GetMapping("/overview")
    public AdminOverview overview() {
        return dashboardService.adminOverview();
    }

    @GetMapping("/scans")
    public List<ScanSummary> allScans() {
        return scanService.allScans();
    }
}
