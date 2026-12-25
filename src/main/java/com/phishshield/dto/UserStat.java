package com.phishshield.dto;

import java.time.LocalDateTime;

public record UserStat(Long id, String username, String fullName, String role, long scans, LocalDateTime createdAt) {
}
