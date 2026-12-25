package com.phishshield.dto;

import java.util.List;

public record DashboardResponse(
        long totalScans,
        long urlScans,
        long emailScans,
        long qrScans,
        long safe,
        long suspicious,
        long highRisk,
        List<DayStat> weekly,
        List<ScanSummary> recent,
        List<RuleStat> topRules,
        long quizAttempts,
        Integer bestQuizPercent,
        Integer lastQuizPercent) {
}
