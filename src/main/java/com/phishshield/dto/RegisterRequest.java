package com.phishshield.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record RegisterRequest(
        @NotBlank(message = "Please choose a username.")
        @Size(min = 3, max = 30, message = "Username must be 3 to 30 characters long.")
        @Pattern(regexp = "^[A-Za-z0-9_.]+$",
                message = "Username can only contain letters, numbers, dots and underscores.")
        String username,

        @NotBlank(message = "Please enter your full name.")
        @Size(min = 2, max = 80, message = "Full name must be 2 to 80 characters long.")
        String fullName,

        @NotBlank(message = "Please choose a password.")
        @Size(min = 6, max = 72, message = "Password must be 6 to 72 characters long.")
        String password) {
}
