package com.phishshield.service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.Binarizer;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.ChecksumException;
import com.google.zxing.DecodeHintType;
import com.google.zxing.FormatException;
import com.google.zxing.LuminanceSource;
import com.google.zxing.NotFoundException;
import com.google.zxing.client.j2se.BufferedImageLuminanceSource;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import com.phishshield.exception.ApiException;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.IOException;
import java.io.InputStream;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Reads the text inside a QR code image using the ZXing library.
 * Only the image is read - the link inside the code is never opened.
 */
@Service
public class QrCodeService {

    public String decode(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw ApiException.badRequest("Please choose an image of a QR code.");
        }
        BufferedImage image;
        try (InputStream in = file.getInputStream()) {
            image = ImageIO.read(in);
        } catch (IOException e) {
            throw ApiException.badRequest("The image could not be read. Please try another file.");
        }
        if (image == null) {
            throw ApiException.badRequest("This file is not a supported image. Please upload a PNG, JPG, GIF or BMP.");
        }
        return decode(image);
    }

    public String decode(BufferedImage image) {
        Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        hints.put(DecodeHintType.POSSIBLE_FORMATS, List.of(BarcodeFormat.QR_CODE));
        hints.put(DecodeHintType.CHARACTER_SET, "UTF-8");

        LuminanceSource source = new BufferedImageLuminanceSource(image);
        // Try normal (dark on light) and inverted (light on dark) codes with two binarizers.
        for (LuminanceSource candidate : List.of(source, source.invert())) {
            for (Binarizer binarizer : List.of(new HybridBinarizer(candidate), new GlobalHistogramBinarizer(candidate))) {
                try {
                    String text = new QRCodeReader().decode(new BinaryBitmap(binarizer), hints).getText();
                    if (text != null && !text.isBlank()) {
                        return text.strip();
                    }
                } catch (NotFoundException | ChecksumException | FormatException e) {
                    // try the next combination
                }
            }
        }
        throw ApiException.badRequest("No QR code was found in this image. Try a sharper, closer picture of the code.");
    }
}
