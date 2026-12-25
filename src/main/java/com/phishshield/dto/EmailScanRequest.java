package com.phishshield.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record EmailScanRequest(
        @Size(max = 320, message = "Sender is too long (maximum 320 characters).")
        String sender,

        @Size(max = 320, message = "Reply-To is too long (maximum 320 characters).")
        String replyTo,

        @Size(max = 500, message = "Subject is too long (maximum 500 characters).")
        String subject,

        @NotBlank(message = "Please paste the email message.")
        @Size(max = 20000, message = "The email is too long (maximum 20,000 characters).")
        String body) {
}
