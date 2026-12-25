package com.phishshield.repository;

import com.phishshield.model.QuizAttempt;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface QuizAttemptRepository extends JpaRepository<QuizAttempt, Long> {

    List<QuizAttempt> findTop20ByUserIdOrderByCreatedAtDesc(Long userId);

    long countByUserId(Long userId);
}
