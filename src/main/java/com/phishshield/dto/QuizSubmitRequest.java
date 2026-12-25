package com.phishshield.dto;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.util.List;

public record QuizSubmitRequest(
        @NotEmpty(message = "Please answer at least one question.")
        @Size(max = 50, message = "Too many answers.")
        List<@Valid Answer> answers) {

    public record Answer(
            @NotNull(message = "Question id is missing.") Long questionId,
            @NotNull(message = "Please answer every question.")
            @Pattern(regexp = "PHISHING|LEGITIMATE", message = "Answer must be PHISHING or LEGITIMATE.")
            String answer) {
    }
}
