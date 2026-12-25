package com.phishshield.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.Arrays;
import java.util.List;

/** An example message for the awareness quiz: genuine or phishing. */
@Entity
@Table(name = "quiz_questions")
public class QuizQuestion {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private QuizChannel channel;

    @Column(nullable = false, length = 200)
    private String sender;

    @Column(length = 300)
    private String subject;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String message;

    @Column(nullable = false)
    private boolean phishing;

    @Column(nullable = false, length = 1000)
    private String explanation;

    /** Clues separated by "|" characters. */
    @Column(nullable = false, length = 1000)
    private String clues;

    protected QuizQuestion() {
        // required by JPA
    }

    public QuizQuestion(QuizChannel channel, String sender, String subject, String message,
                        boolean phishing, String explanation, String clues) {
        this.channel = channel;
        this.sender = sender;
        this.subject = subject;
        this.message = message;
        this.phishing = phishing;
        this.explanation = explanation;
        this.clues = clues;
    }

    public Long getId() {
        return id;
    }

    public QuizChannel getChannel() {
        return channel;
    }

    public String getSender() {
        return sender;
    }

    public String getSubject() {
        return subject;
    }

    public String getMessage() {
        return message;
    }

    public boolean isPhishing() {
        return phishing;
    }

    public String getExplanation() {
        return explanation;
    }

    public List<String> getClueList() {
        return Arrays.stream(clues.split("\\|"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }
}
