package com.phishshield.detection;

import java.util.ArrayList;
import java.util.List;

/**
 * Collects the findings of every rule and adds up the risk score.
 * The final score is the sum of all points, capped to the range 0-100.
 */
final class ScoreCard {

    private final List<FindingResult> findings = new ArrayList<>();

    void add(String code, String title, String detail, int points) {
        findings.add(new FindingResult(code, title, limit(detail), points));
    }

    /** Adds an information-only note that does not change the score. */
    void info(String code, String title, String detail) {
        add(code, title, detail, 0);
    }

    boolean has(String code) {
        return findings.stream().anyMatch(f -> f.code().equals(code));
    }

    boolean hasWarnings() {
        return findings.stream().anyMatch(f -> f.points() > 0);
    }

    AnalysisResult build() {
        int total = findings.stream().mapToInt(FindingResult::points).sum();
        return new AnalysisResult(total, findings);
    }

    /** Keeps details short enough for the database column (1000 characters). */
    private static String limit(String text) {
        if (text == null) {
            return "";
        }
        return text.length() <= 990 ? text : text.substring(0, 987) + "...";
    }
}
