package com.phishshield.detection;

import com.phishshield.model.Severity;

/**
 * One explainable warning sign produced by a detection rule.
 *
 * @param code   stable rule identifier (e.g. LOOKALIKE_DOMAIN)
 * @param title  short human readable name of the rule
 * @param detail what exactly was found and why it matters
 * @param points how much this rule adds to the 0-100 risk score (0 = information only)
 */
public record FindingResult(String code, String title, String detail, int points) {

    public Severity severity() {
        return Severity.fromPoints(points);
    }
}
