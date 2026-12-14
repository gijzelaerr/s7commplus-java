package io.github.gijzelaerr.s7commplus;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;

/**
 * Decoder oracle for the lean-s7commplus conformance corpus: {@code KIND HEX} lines in,
 * {@code ok RESULT CONSUMED} or {@code err} out, as {@code DecodeMain.lean} answers. Kinds this
 * library does not decode yet answer {@code err}.
 */
public final class DecodeOracle {
    private DecodeOracle() {}

    private static byte[] parseHex(String text) {
        if (text.length() % 2 != 0) {
            return null;
        }
        byte[] data = new byte[text.length() / 2];
        for (int i = 0; i < data.length; i++) {
            int high = Character.digit(text.charAt(2 * i), 16);
            int low = Character.digit(text.charAt(2 * i + 1), 16);
            if (high < 0 || low < 0) {
                return null;
            }
            data[i] = (byte) (high * 16 + low);
        }
        return data;
    }

    static String answer(String line) {
        String trimmed = line.replaceAll("[\r ]+$", "");
        int space = trimmed.indexOf(' ');
        String kind = space < 0 ? trimmed : trimmed.substring(0, space);
        String hex = space < 0 ? "" : trimmed.substring(space + 1);
        if (hex.indexOf(' ') >= 0) {
            return "err";
        }
        byte[] data = parseHex(hex);
        if (data == null) {
            return "err";
        }
        try {
            switch (kind) {
                case "u32": {
                    Vlq.Decoded d = Vlq.decodeUInt32(data, 0);
                    return "ok " + d.value() + " " + d.consumed();
                }
                case "u64": {
                    Vlq.Decoded d = Vlq.decodeUInt64(data, 0);
                    return "ok " + Long.toUnsignedString(d.value()) + " " + d.consumed();
                }
                case "i32": {
                    Vlq.Decoded d = Vlq.decodeInt32(data, 0);
                    return "ok " + d.value() + " " + d.consumed();
                }
                case "i64": {
                    Vlq.Decoded d = Vlq.decodeInt64(data, 0);
                    return "ok " + d.value() + " " + d.consumed();
                }
                default:
                    return "err";
            }
        } catch (DecodeException e) {
            return "err";
        }
    }

    public static void main(String[] args) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        BufferedWriter out = new BufferedWriter(new OutputStreamWriter(System.out, StandardCharsets.US_ASCII));
        String line;
        while ((line = in.readLine()) != null) {
            out.write(answer(line));
            out.write('\n');
        }
        out.flush();
    }
}
