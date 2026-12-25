package com.phishshield.dto;

/** How often a detection rule was triggered. */
public record RuleStat(String code, String title, long count) {
}
