package com.phishshield.model;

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
import jakarta.persistence.Table;

/** One warning sign (or informational note) detected during a scan. */
@Entity
@Table(name = "scan_findings")
public class Finding {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id", nullable = false)
    private Scan scan;

    /** Rule identifier, e.g. LOOKALIKE_DOMAIN. Used for statistics. */
    @Column(nullable = false, length = 40)
    private String code;

    @Column(nullable = false, length = 150)
    private String title;

    @Column(nullable = false, length = 1000)
    private String detail;

    /** Points this rule added to the risk score (0 = information only). */
    @Column(nullable = false)
    private int points;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private Severity severity;

    protected Finding() {
        // required by JPA
    }

    public Finding(String code, String title, String detail, int points, Severity severity) {
        this.code = code;
        this.title = title;
        this.detail = detail;
        this.points = points;
        this.severity = severity;
    }

    void setScan(Scan scan) {
        this.scan = scan;
    }

    public Long getId() {
        return id;
    }

    public Scan getScan() {
        return scan;
    }

    public String getCode() {
        return code;
    }

    public String getTitle() {
        return title;
    }

    public String getDetail() {
        return detail;
    }

    public int getPoints() {
        return points;
    }

    public Severity getSeverity() {
        return severity;
    }
}
