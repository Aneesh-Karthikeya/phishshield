package com.phishshield.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ChangePasswordRequest(
        @NotBlank(message = "Please enter your current password.") String currentPassword,
        @NotBlank(message = "Please choose a new password.")
        @Size(min = 6, max = 72, message = "New password must be 6 to 72 characters long.")
        String newPassword) {
}
