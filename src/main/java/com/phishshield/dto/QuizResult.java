package com.phishshield.dto;

import java.util.List;

public record QuizResult(int score, int total, int percent, String verdict, List<QuestionResult> results) {

    public record QuestionResult(
            Long id,
            String channel,
            String sender,
            String subject,
            String message,
            String yourAnswer,
            String correctAnswer,
            boolean correct,
            String explanation,
            List<String> clues) {
    }
}
