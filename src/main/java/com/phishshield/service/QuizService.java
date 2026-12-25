package com.phishshield.service;

import com.phishshield.dto.QuizAttemptDto;
import com.phishshield.dto.QuizQuestionDto;
import com.phishshield.dto.QuizResult;
import com.phishshield.dto.QuizSubmitRequest;
import com.phishshield.exception.ApiException;
import com.phishshield.model.QuizAttempt;
import com.phishshield.model.QuizQuestion;
import com.phishshield.repository.QuizAttemptRepository;
import com.phishshield.repository.QuizQuestionRepository;
import com.phishshield.repository.UserRepository;
import com.phishshield.security.AuthUser;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

/** The phishing awareness quiz: random example messages, scoring and explanations. */
@Service
public class QuizService {

    public static final String PHISHING = "PHISHING";
    public static final String LEGITIMATE = "LEGITIMATE";

    private final QuizQuestionRepository questionRepository;
    private final QuizAttemptRepository attemptRepository;
    private final UserRepository userRepository;

    public QuizService(QuizQuestionRepository questionRepository, QuizAttemptRepository attemptRepository,
                       UserRepository userRepository) {
        this.questionRepository = questionRepository;
        this.attemptRepository = attemptRepository;
        this.userRepository = userRepository;
    }

    @Transactional(readOnly = true)
    public List<QuizQuestionDto> randomQuestions(int count) {
        int size = Math.max(1, Math.min(count, 20));
        List<QuizQuestion> all = new ArrayList<>(questionRepository.findAll());
        Collections.shuffle(all);
        return all.stream()
                .limit(size)
                .map(q -> new QuizQuestionDto(q.getId(), q.getChannel().name(), q.getSender(), q.getSubject(),
                        q.getMessage()))
                .toList();
    }

    @Transactional
    public QuizResult submit(AuthUser user, QuizSubmitRequest request) {
        Set<Long> seen = new HashSet<>();
        for (QuizSubmitRequest.Answer a : request.answers()) {
            if (!seen.add(a.questionId())) {
                throw ApiException.badRequest("Each question can only be answered once.");
            }
        }
        Map<Long, QuizQuestion> questions = questionRepository.findAllById(seen).stream()
                .collect(Collectors.toMap(QuizQuestion::getId, Function.identity()));
        if (questions.size() != seen.size()) {
            throw ApiException.badRequest("One of the questions no longer exists. Please start a new quiz.");
        }

        int score = 0;
        List<QuizResult.QuestionResult> results = new ArrayList<>();
        for (QuizSubmitRequest.Answer a : request.answers()) {
            QuizQuestion q = questions.get(a.questionId());
            String correctAnswer = q.isPhishing() ? PHISHING : LEGITIMATE;
            boolean correct = correctAnswer.equals(a.answer());
            if (correct) {
                score++;
            }
            results.add(new QuizResult.QuestionResult(q.getId(), q.getChannel().name(), q.getSender(),
                    q.getSubject(), q.getMessage(), a.answer(), correctAnswer, correct, q.getExplanation(),
                    q.getClueList()));
        }

        int total = results.size();
        attemptRepository.save(new QuizAttempt(userRepository.getReferenceById(user.id()), score, total));
        int percent = Math.round(score * 100f / total);
        return new QuizResult(score, total, percent, verdict(percent), results);
    }

    @Transactional(readOnly = true)
    public List<QuizAttemptDto> attempts(AuthUser user) {
        return attemptRepository.findTop20ByUserIdOrderByCreatedAtDesc(user.id()).stream()
                .map(a -> new QuizAttemptDto(a.getId(), a.getScore(), a.getTotal(), a.getPercent(), a.getCreatedAt()))
                .toList();
    }

    private static String verdict(int percent) {
        if (percent >= 90) {
            return "Excellent - you spot phishing like a pro.";
        }
        if (percent >= 70) {
            return "Good job. Review the ones you missed below.";
        }
        if (percent >= 50) {
            return "Not bad, but a few tricks fooled you. Read the explanations below.";
        }
        return "Keep practising - phishing is designed to fool people. The explanations below show what to look for.";
    }
}
