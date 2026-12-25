package com.phishshield.dto;

import com.phishshield.model.Scan;

import java.time.LocalDateTime;

/** One row in the scan history. */
public record ScanSummary(
        Long id,
        String type,
        String target,
        int riskScore,
        String riskLevel,
        String riskLabel,
        LocalDateTime createdAt,
        String username) {

    public static ScanSummary from(Scan s, String username) {
        return new ScanSummary(s.getId(), s.getType().name(), s.getTarget(), s.getRiskScore(),
                s.getRiskLevel().name(), s.getRiskLevel().getLabel(), s.getCreatedAt(), username);
    }
}
