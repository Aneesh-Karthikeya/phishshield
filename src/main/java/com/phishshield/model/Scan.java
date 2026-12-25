package com.phishshield.model;

import jakarta.persistence.CascadeType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.OneToMany;
import jakarta.persistence.OrderBy;
import jakarta.persistence.Table;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;

/** One analysis (URL, email or QR code) saved in the scan history. */
@Entity
@Table(name = "scans")
public class Scan {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Enumerated(EnumType.STRING)
    @Column(name = "scan_type", nullable = false, length = 10)
    private ScanType type;

    /** Short text shown in lists: the URL, or the email subject. */
    @Column(nullable = false, length = 500)
    private String target;

    /** The full input that was analysed. */
    @Column(name = "input_text", nullable = false, columnDefinition = "MEDIUMTEXT")
    private String inputText;

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_level", nullable = false, length = 15)
    private RiskLevel riskLevel;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS);

    @OneToMany(mappedBy = "scan", cascade = CascadeType.ALL, orphanRemoval = true)
    @OrderBy("points DESC, id ASC")
    private List<Finding> findings = new ArrayList<>();

    protected Scan() {
        // required by JPA
    }

    public Scan(User user, ScanType type, String target, String inputText, int riskScore, RiskLevel riskLevel) {
        this.user = user;
        this.type = type;
        this.target = target;
        this.inputText = inputText;
        this.riskScore = riskScore;
        this.riskLevel = riskLevel;
    }

    public void addFinding(Finding finding) {
        finding.setScan(this);
        findings.add(finding);
    }

    public Long getId() {
        return id;
    }

    public User getUser() {
        return user;
    }

    public ScanType getType() {
        return type;
    }

    public String getTarget() {
        return target;
    }

    public String getInputText() {
        return inputText;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public List<Finding> getFindings() {
        return findings;
    }
}
