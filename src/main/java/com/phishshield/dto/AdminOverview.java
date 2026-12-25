package com.phishshield.dto;

import java.util.List;

public record AdminOverview(
        long users,
        long totalScans,
        long urlScans,
        long emailScans,
        long qrScans,
        long safe,
        long suspicious,
        long highRisk,
        List<DayStat> weekly,
        List<RuleStat> topRules,
        List<UserStat> userStats,
        List<ScanSummary> recent) {
}
