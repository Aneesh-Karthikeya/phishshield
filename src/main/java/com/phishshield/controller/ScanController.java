package com.phishshield.controller;

import com.phishshield.dto.EmailScanRequest;
import com.phishshield.dto.ScanResponse;
import com.phishshield.dto.ScanSummary;
import com.phishshield.dto.UrlScanRequest;
import com.phishshield.security.AuthUser;
import com.phishshield.service.ScanService;
import jakarta.validation.Valid;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.util.List;

/** URL, email and QR scanning, scan history and reports. */
@RestController
@RequestMapping("/api")
public class ScanController {

    private final ScanService scanService;

    public ScanController(ScanService scanService) {
        this.scanService = scanService;
    }

    @PostMapping("/scan/url")
    public ScanResponse scanUrl(AuthUser user, @Valid @RequestBody UrlScanRequest request) {
        return scanService.scanUrl(user, request.url());
    }

    @PostMapping("/scan/email")
    public ScanResponse scanEmail(AuthUser user, @Valid @RequestBody EmailScanRequest request) {
        return scanService.scanEmail(user, request);
    }

    @PostMapping(value = "/scan/qr", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ScanResponse scanQr(AuthUser user, @RequestParam("file") MultipartFile file) {
        return scanService.scanQr(user, file);
    }

    @GetMapping("/scans")
    public List<ScanSummary> history(AuthUser user,
                                     @RequestParam(required = false) String type,
                                     @RequestParam(required = false) String level) {
        return scanService.history(user, type, level);
    }

    @GetMapping("/scans/{id}")
    public ScanResponse report(AuthUser user, @PathVariable Long id) {
        return scanService.report(user, id);
    }

    @DeleteMapping("/scans/{id}")
    public ResponseEntity<Void> delete(AuthUser user, @PathVariable Long id) {
        scanService.delete(user, id);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/scans/{id}/download")
    public ResponseEntity<byte[]> download(AuthUser user, @PathVariable Long id) {
        byte[] body = scanService.textReport(user, id).getBytes(StandardCharsets.UTF_8);
        return ResponseEntity.ok()
                .contentType(new MediaType("text", "plain", StandardCharsets.UTF_8))
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        ContentDisposition.attachment().filename("phishshield-report-" + id + ".txt").build().toString())
                .body(body);
    }
}
