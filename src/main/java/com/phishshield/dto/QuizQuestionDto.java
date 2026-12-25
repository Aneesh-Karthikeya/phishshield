package com.phishshield.dto;

/** A quiz question as shown to the user (the answer is NOT included). */
public record QuizQuestionDto(Long id, String channel, String sender, String subject, String message) {
}
