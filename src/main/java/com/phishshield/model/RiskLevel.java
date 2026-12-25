package com.phishshield.model;

/**
 * Risk band derived from the 0-100 risk score.
 * 0-29 = Safe, 30-59 = Suspicious, 60-100 = High Risk.
 */
public enum RiskLevel {
    SAFE("Safe"),
    SUSPICIOUS("Suspicious"),
    HIGH_RISK("High Risk");

    public static final int SUSPICIOUS_FROM = 30;
    public static final int HIGH_RISK_FROM = 60;

    private final String label;

    RiskLevel(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public static RiskLevel fromScore(int score) {
        if (score >= HIGH_RISK_FROM) {
            return HIGH_RISK;
        }
        if (score >= SUSPICIOUS_FROM) {
            return SUSPICIOUS;
        }
        return SAFE;
    }
}
