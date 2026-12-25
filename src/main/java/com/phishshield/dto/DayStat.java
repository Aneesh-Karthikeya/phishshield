package com.phishshield.dto;

/** Number of scans per risk level on one day (for the weekly chart). */
public record DayStat(String date, String label, long safe, long suspicious, long highRisk) {
}
