package com.phishshield.dto;

import java.time.LocalDateTime;

public record QuizAttemptDto(Long id, int score, int total, int percent, LocalDateTime createdAt) {
}
