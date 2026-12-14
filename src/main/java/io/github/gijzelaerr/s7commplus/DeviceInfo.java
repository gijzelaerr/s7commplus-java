package io.github.gijzelaerr.s7commplus;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * What a PLC's ServerSessionVersion says about it, ported from s7commplus {@code devices.py}.
 *
 * @param deviceString the PAOM string as sent, e.g. {@code 1;6ES7 512-1SK01-0AB0;V1.8}
 * @param orderNumber the article number, e.g. {@code 6ES7 512-1SK01-0AB0}
 * @param firmware the firmware version as sent, e.g. {@code V1.8}
 * @param name the module name from the device table, or null when unknown
 * @param family {@link #family(String)} of the order number, or null
 */
public record DeviceInfo(String deviceString, String orderNumber, String firmware, String name, String family) {
    /**
     * Order number to module name for S7-1200/1500 controllers, their SIPLUS variants, the
     * software controllers and PLCSIM, from s7commplus (resource {@code devices.tsv}).
     */
    public static final Map<String, String> DEVICE_NAMES = loadNames();

    private static final Pattern SP_OR_SOFTWARE = Pattern.compile("\\b1\\d{3}SP|\\b15\\d\\dS\\b");

    private static Map<String, String> loadNames() {
        Map<String, String> names = new LinkedHashMap<>();
        try (InputStream in = DeviceInfo.class.getResourceAsStream("/devices.tsv")) {
            if (in == null) {
                throw new IllegalStateException("devices.tsv is missing");
            }
            for (String line : new String(in.readAllBytes(), StandardCharsets.UTF_8).split("\r?\n")) {
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                int tab = line.indexOf('\t');
                names.put(line.substring(0, tab), line.substring(tab + 1));
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return Collections.unmodifiableMap(names);
    }

    /**
     * Splits a PAOM string {@code <series>;<order number>;<firmware>}, with any padding around the
     * fields, or returns null when it has fewer than three fields.
     */
    public static DeviceInfo parse(String deviceString) {
        String[] fields = deviceString.split(";", -1);
        if (fields.length < 3 || fields[1].strip().isEmpty()) {
            return null;
        }
        String orderNumber = fields[1].strip();
        return new DeviceInfo(deviceString, orderNumber, fields[fields.length - 1].strip(), name(orderNumber),
                family(orderNumber));
    }

    /** The module name of an order number (or of the middle field of a PAOM string), or null. */
    public static String name(String orderNumber) {
        String key = orderNumber.strip();
        if (key.contains(";")) {
            String[] fields = key.split(";", -1);
            key = fields[1].strip();
        }
        return DEVICE_NAMES.get(key);
    }

    /**
     * The controller family: {@code s7-1200}, {@code s7-1500}, {@code s7-1500-sp} (SP and
     * software controllers), {@code plcsim} or {@code et200}; null when unknown.
     */
    public static String family(String orderNumber) {
        String name = name(orderNumber);
        if (name == null) {
            return null;
        }
        String upper = name.toUpperCase(Locale.ROOT);
        if (upper.contains("ET200")) {
            return "et200";
        }
        if (upper.contains("SIM") || upper.contains("SIMULATION")) {
            return "plcsim";
        }
        if (SP_OR_SOFTWARE.matcher(upper).find()) {
            return "s7-1500-sp";
        }
        if (upper.contains("CPU 15")) {
            return "s7-1500";
        }
        if (upper.contains("CPU 12")) {
            return "s7-1200";
        }
        return null;
    }
}
