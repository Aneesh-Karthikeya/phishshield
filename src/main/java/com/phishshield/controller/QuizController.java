package com.phishshield.controller;

import com.phishshield.dto.QuizAttemptDto;
import com.phishshield.dto.QuizQuestionDto;
import com.phishshield.dto.QuizResult;
import com.phishshield.dto.QuizSubmitRequest;
import com.phishshield.security.AuthUser;
import com.phishshield.service.QuizService;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/quiz")
public class QuizController {

    private final QuizService quizService;

    public QuizController(QuizService quizService) {
        this.quizService = quizService;
    }

    @GetMapping("/questions")
    public List<QuizQuestionDto> questions(AuthUser user, @RequestParam(defaultValue = "10") int count) {
        return quizService.randomQuestions(count);
    }

    @PostMapping("/submit")
    public QuizResult submit(AuthUser user, @Valid @RequestBody QuizSubmitRequest request) {
        return quizService.submit(user, request);
    }

    @GetMapping("/attempts")
    public List<QuizAttemptDto> attempts(AuthUser user) {
        return quizService.attempts(user);
    }
}
