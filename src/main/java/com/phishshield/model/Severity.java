package com.phishshield.model;

/** How serious a single warning sign is, based on the points it adds. */
public enum Severity {
    INFO, LOW, MEDIUM, HIGH;

    public static Severity fromPoints(int points) {
        if (points >= 25) {
            return HIGH;
        }
        if (points >= 10) {
            return MEDIUM;
        }
        if (points > 0) {
            return LOW;
        }
        return INFO;
    }
}
