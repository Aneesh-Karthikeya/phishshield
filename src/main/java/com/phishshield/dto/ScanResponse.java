package com.phishshield.dto;

import java.time.LocalDateTime;
import java.util.List;

/** A complete scan result, used both right after scanning and for the detailed report. */
public record ScanResponse(
        Long id,
        String type,
        String target,
        String inputText,
        int riskScore,
        String riskLevel,
        String riskLabel,
        List<FindingDto> findings,
        List<String> recommendations,
        LocalDateTime createdAt,
        String username) {
}
