package com.phishshield.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record UrlScanRequest(
        @NotBlank(message = "Please enter a URL to check.")
        @Size(max = 2048, message = "URL is too long (maximum 2048 characters).")
        String url) {
}
