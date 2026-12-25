package com.phishshield.detection;

import com.phishshield.model.RiskLevel;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/** The outcome of analysing a URL or an email: score, risk band and the reasons. */
public final class AnalysisResult {

    private final int score;
    private final RiskLevel level;
    private final List<FindingResult> findings;

    public AnalysisResult(int score, List<FindingResult> findings) {
        this.score = Math.max(0, Math.min(100, score));
        this.level = RiskLevel.fromScore(this.score);
        List<FindingResult> sorted = new ArrayList<>(findings);
        // Highest-impact findings first, information-only notes last.
        sorted.sort(Comparator.comparingInt(FindingResult::points).reversed());
        this.findings = List.copyOf(sorted);
    }

    public int getScore() {
        return score;
    }

    public RiskLevel getLevel() {
        return level;
    }

    public List<FindingResult> getFindings() {
        return findings;
    }

    /** Only the findings that actually raised the score. */
    public List<FindingResult> getWarnings() {
        return findings.stream().filter(f -> f.points() > 0).toList();
    }

    public Set<String> getCodes() {
        return findings.stream().map(FindingResult::code).collect(Collectors.toSet());
    }

    public boolean hasCode(String code) {
        return findings.stream().anyMatch(f -> f.code().equals(code));
    }

    /** Returns a copy of this result with one extra finding added (score recalculated). */
    public AnalysisResult withFinding(FindingResult extra) {
        List<FindingResult> list = new ArrayList<>(findings);
        list.add(extra);
        int raw = list.stream().mapToInt(FindingResult::points).sum();
        return new AnalysisResult(raw, list);
    }
}
