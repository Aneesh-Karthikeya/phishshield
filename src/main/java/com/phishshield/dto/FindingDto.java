package com.phishshield.dto;

import com.phishshield.detection.FindingResult;
import com.phishshield.model.Finding;

public record FindingDto(String code, String title, String detail, int points, String severity) {

    public static FindingDto from(Finding f) {
        return new FindingDto(f.getCode(), f.getTitle(), f.getDetail(), f.getPoints(), f.getSeverity().name());
    }

    public static FindingDto from(FindingResult f) {
        return new FindingDto(f.code(), f.title(), f.detail(), f.points(), f.severity().name());
    }
}
