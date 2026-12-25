package com.phishshield.service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.qrcode.QRCodeWriter;
import com.phishshield.exception.ApiException;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockMultipartFile;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class QrCodeServiceTest {

    private final QrCodeService service = new QrCodeService();

    /** Creates a QR code PNG in memory, like a photo the user would upload. */
    public static byte[] qrPng(String text) throws Exception {
        BufferedImage image = MatrixToImageWriter.toBufferedImage(
                new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 300, 300));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(image, "png", out);
        return out.toByteArray();
    }

    @Test
    void readsTheLinkInsideAQrCode() throws Exception {
        String link = "http://paypa1-security-login.example.com";
        MockMultipartFile file = new MockMultipartFile("file", "qr.png", "image/png", qrPng(link));
        assertThat(service.decode(file)).isEqualTo(link);
    }

    @Test
    void rejectsFilesThatAreNotImages() {
        MockMultipartFile file = new MockMultipartFile("file", "notes.txt", "text/plain", "hello".getBytes());
        assertThatThrownBy(() -> service.decode(file)).isInstanceOf(ApiException.class);
    }

    @Test
    void reportsWhenNoQrCodeIsFound() throws Exception {
        BufferedImage blank = new BufferedImage(200, 200, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(blank, "png", out);
        MockMultipartFile file = new MockMultipartFile("file", "blank.png", "image/png", out.toByteArray());
        assertThatThrownBy(() -> service.decode(file))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("No QR code");
    }
}
