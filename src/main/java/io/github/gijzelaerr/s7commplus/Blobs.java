package io.github.gijzelaerr.s7commplus;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Logger;
import java.util.zip.Adler32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Document;
import org.xml.sax.SAXException;

/**
 * The zlib-compressed XML documents S7-1200/1500 PLCs send in EXPLORE replies (interface
 * descriptions, comments, block headers), a port of s7commplus {@code blob_decompressor}. Most
 * are compressed against one of 19 Siemens preset dictionaries, which the zlib header names by
 * Adler-32. The dictionaries come from thomas-v2/S7CommPlusDriver under the LGPL-3.0, so the
 * main jar does not contain them: add the {@code zlib-dicts} classifier artifact of this library
 * to the class path, or call {@link #loadDictionaries(Path)} with a folder that holds them.
 * Without them, decompressing a stream that names a dictionary throws.
 */
public final class Blobs {
    private Blobs() {}

    private static final Logger LOG = Logger.getLogger(Blobs.class.getName());

    /** A preset dictionary: the Adler-32 that names it, its kind (e.g. {@code "IdentES"}) and version. */
    public record Preset(long adler, String kind, long version) {}

    /** A decompressed preset-dictionary stream: its dictionary, where it starts and its text. */
    public record PresetStream(Preset preset, int offset, String text) {
        /** The text parsed as XML (no DTDs or external entities). */
        public Document xml() throws S7CommPlusException {
            return parseXml(text);
        }
    }

    private static final String[] DICTIONARY_FILES = {
        "1398a37f_CompilerSettings_90000001.xml", "1bac39f0_DebugInfo_90000001.xml", "3c55436a_LineComm_98000001.xml",
        "4b8416f0_IntfDesc_90000001.xml", "5814b03b_IdentES_98000001.xml", "66052b13_DebugInfo_IntfDesc_98000001.xml",
        "79b2bda3_LineComm_90000001.xml", "81d8db20_IdentES_90000002.xml", "845fc605_NWT_98000001.xml",
        "9b6a3a92_ExtRefData_90000001.xml", "ab6fa31e_NWC_90000001.xml", "b0155ff8_IntRefData_98000001.xml",
        "c5d26ac3_NWC_98000001.xml", "ce9b821b_IntfDescTag_90000001.xml", "da4a88f4_IntRefData_90000001.xml",
        "df91b6bb_IdentES_90000001.xml", "e2729ea1_TagLineComm_90000001.xml", "efaeae49_BodyDesc_90000001.xml",
        "fd69ac74_NWT_90000001.xml",
    };

    private static final Map<Long, Preset> PRESETS;
    private static final Map<Long, String> FILES = new LinkedHashMap<>();
    private static final Map<Long, byte[]> DICTIONARIES = new ConcurrentHashMap<>();
    private static final java.util.concurrent.atomic.AtomicBoolean WARNED_MISSING = new java.util.concurrent.atomic.AtomicBoolean();

    static {
        Map<Long, Preset> presets = new LinkedHashMap<>();
        for (String file : DICTIONARY_FILES) {
            String stem = file.substring(0, file.length() - ".xml".length());
            int first = stem.indexOf('_');
            int last = stem.lastIndexOf('_');
            long adler = Long.parseLong(stem.substring(0, first), 16);
            presets.put(adler, new Preset(adler, stem.substring(first + 1, last).replace('_', ' '),
                    Long.parseLong(stem.substring(last + 1), 16)));
            FILES.put(adler, file);
            try (InputStream in = Blobs.class.getResourceAsStream("zlib_dicts/" + file)) {
                if (in != null) {
                    store(adler, in.readAllBytes());
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
        PRESETS = Collections.unmodifiableMap(presets);
    }

    private static void store(long adler, byte[] bytes) {
        int end = bytes.length;
        while (end > 0 && bytes[end - 1] == '\n') {
            end--; // as s7commplus reads them: rstrip(b"\n")
        }
        DICTIONARIES.put(adler, java.util.Arrays.copyOf(bytes, end));
    }

    /** The preset dictionaries the PLCs use, by Adler-32, whether loaded or not. */
    public static Map<Long, Preset> presets() {
        return PRESETS;
    }

    /** Whether the dictionary with this Adler-32 is loaded. */
    public static boolean dictionaryLoaded(long adler) {
        return DICTIONARIES.containsKey(adler);
    }

    /**
     * Loads the preset dictionaries from a folder holding the S7CommPlusDriver files under their
     * usual names (for example {@code 4b8416f0_IntfDesc_90000001.xml}). Files whose content does not
     * match the Adler-32 in their name are refused.
     *
     * @param dir the folder
     * @return the number of dictionaries loaded
     * @throws IOException if a file cannot be read or does not match its Adler-32
     */
    public static int loadDictionaries(Path dir) throws IOException {
        int loaded = 0;
        for (Map.Entry<Long, String> entry : FILES.entrySet()) {
            Path file = dir.resolve(entry.getValue());
            if (!Files.isRegularFile(file)) {
                continue;
            }
            byte[] bytes = Files.readAllBytes(file);
            int end = bytes.length;
            while (end > 0 && bytes[end - 1] == '\n') {
                end--;
            }
            Adler32 adler = new Adler32();
            adler.update(bytes, 0, end);
            if (adler.getValue() != entry.getKey()) {
                throw new IOException(String.format("%s does not match its Adler-32 %08x", file, entry.getKey()));
            }
            store(entry.getKey(), bytes);
            loaded++;
        }
        return loaded;
    }

    private static long u32(byte[] data, int offset) {
        return (data[offset] & 0xffL) << 24 | (data[offset + 1] & 0xffL) << 16 | (data[offset + 2] & 0xffL) << 8
                | (data[offset + 3] & 0xffL);
    }

    /**
     * Decompresses the zlib stream at {@code offset}, supplying the preset dictionary its header
     * names. As in s7commplus, a preset-dictionary stream cut short gives the text decoded so far.
     *
     * @throws S7CommPlusException if the stream names an unknown dictionary, is not valid deflate
     *     data (or, without a preset dictionary, is incomplete) or the text is not UTF-8
     */
    public static String decompress(byte[] data, int offset) throws S7CommPlusException {
        return decompress(data, offset, DICTIONARIES::get, null);
    }

    /**
     * {@link #decompress(byte[], int)} with the dictionaries {@code lookup} finds by Adler-32;
     * {@code truncated}, when given, is set when a preset-dictionary stream is cut short.
     */
    private static String decompress(byte[] data, int offset, java.util.function.LongFunction<byte[]> lookup,
            boolean[] truncated) throws S7CommPlusException {
        int length = data.length - offset;
        Inflater inflater;
        int start;
        boolean preset = length >= 6 && (data[offset] & 0xff) == 0x78 && (data[offset + 1] & 0x20) != 0;
        if (preset) {
            long adler = u32(data, offset + 2);
            byte[] dictionary = lookup.apply(adler);
            if (dictionary == null) {
                Preset known = PRESETS.get(adler);
                if (known != null) {
                    throw new S7CommPlusException(String.format("zlib preset dictionary %s (adler32=0x%08x) is not loaded: add"
                            + " io.github.gijzelaerr:s7commplus with classifier zlib-dicts to the class path, or call"
                            + " Blobs.loadDictionaries", known.kind(), adler));
                }
                throw new S7CommPlusException(String.format("Unknown zlib preset dictionary: adler32=0x%08x", adler));
            }
            inflater = new Inflater(true);
            inflater.setDictionary(dictionary);
            start = offset + 6;
        } else {
            inflater = new Inflater();
            start = offset;
        }
        try {
            inflater.setInput(data, start, data.length - start);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            while (!inflater.finished()) {
                int n = inflater.inflate(buffer);
                if (n == 0) {
                    if (inflater.needsDictionary()) {
                        throw new S7CommPlusException("zlib stream needs a dictionary it does not name");
                    }
                    if (inflater.needsInput()) {
                        if (!preset) {
                            throw new S7CommPlusException("Incomplete or truncated zlib stream");
                        }
                        if (truncated != null) {
                            truncated[0] = true;
                        }
                        break;
                    }
                }
                out.write(buffer, 0, n);
            }
            if (truncated != null && truncated[0]) {
                return "";
            }
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(out.toByteArray()))
                    .toString();
        } catch (DataFormatException e) {
            throw new S7CommPlusException("Invalid zlib stream: " + e.getMessage(), e);
        } catch (CharacterCodingException e) {
            throw new S7CommPlusException("Decompressed text is not UTF-8", e);
        } finally {
            inflater.end();
        }
    }

    /** One preset-dictionary header: where it starts and its dictionary. */
    public record Header(int offset, Preset preset) {}

    /**
     * Every preset-dictionary zlib header in {@code data}, in order: CMF 0x78, the FDICT flag,
     * a valid FCHECK and a known dictionary. A match can be a coincidence inside compressed data.
     */
    public static List<Header> presetHeaders(byte[] data) {
        List<Header> headers = new ArrayList<>();
        for (int i = 0; i + 6 <= data.length; i++) {
            if ((data[i] & 0xff) != 0x78 || (data[i + 1] & 0x20) == 0
                    || ((data[i] & 0xff) << 8 | (data[i + 1] & 0xff)) % 31 != 0) {
                continue;
            }
            Preset preset = PRESETS.get(u32(data, i + 2));
            if (preset != null) {
                headers.add(new Header(i, preset));
            }
        }
        return headers;
    }

    /**
     * Every preset-dictionary stream in {@code data} that decompresses to a non-empty text, in
     * order (s7commplus {@code iter_preset_streams}).
     */
    public static List<PresetStream> presetStreams(byte[] data) {
        List<PresetStream> streams = new ArrayList<>();
        for (Header header : presetHeaders(data)) {
            if (!DICTIONARIES.containsKey(header.preset().adler()) && !WARNED_MISSING.getAndSet(true)) {
                LOG.warning("zlib preset dictionaries are not loaded, so comments and interface descriptions are"
                        + " skipped: add io.github.gijzelaerr:s7commplus with classifier zlib-dicts to the class path");
            }
            String text;
            try {
                text = decompress(data, header.offset());
            } catch (S7CommPlusException e) {
                LOG.fine(() -> "Skipping " + header.preset().kind() + " stream at offset " + header.offset() + ": "
                        + e.getMessage());
                continue;
            }
            if (!text.isEmpty()) {
                streams.add(new PresetStream(header.preset(), header.offset(), text));
            }
        }
        return streams;
    }

    /**
     * The first zlib stream found in {@code data}, decompressed, or null (s7commplus
     * {@code find_and_decompress}): the first {@code 78 7D} (a preset dictionary), else the first
     * standard header ({@code 78 01}, {@code 78 5E}, {@code 78 9C}, {@code 78 DA}) that decodes.
     */
    public static String findAndDecompress(byte[] data) {
        return findAndDecompress(data, DICTIONARIES::get, null);
    }

    /**
     * {@link #findAndDecompress(byte[])} with the given preset dictionaries instead of the loaded
     * ones, refusing (null, with {@code refused} set) a reply whose preset-dictionary stream is
     * cut short: s7commplus takes the part inflated so far, which is no document (s7commplus-lean
     * {@code ExploreXml.findAndDecompress}). For the conformance oracle.
     */
    static String findAndDecompressWith(byte[] data, List<byte[]> dictionaries, boolean[] refused) {
        java.util.function.LongFunction<byte[]> lookup = adler -> {
            for (byte[] dictionary : dictionaries) {
                java.util.zip.Adler32 sum = new java.util.zip.Adler32();
                sum.update(dictionary);
                if (sum.getValue() == adler) {
                    return dictionary;
                }
            }
            return null;
        };
        return findAndDecompress(data, lookup, refused);
    }

    private static String findAndDecompress(byte[] data, java.util.function.LongFunction<byte[]> lookup, boolean[] refused) {
        for (int second : new int[] {0x7d, 0x01, 0x5e, 0x9c, 0xda}) {
            for (int i = 0; i + 1 < data.length; i++) {
                if ((data[i] & 0xff) == 0x78 && (data[i + 1] & 0xff) == second) {
                    try {
                        boolean[] truncated = {false};
                        String text = decompress(data, i, lookup, refused == null ? null : truncated);
                        if (truncated[0] && refused != null) {
                            refused[0] = true;
                            return null;
                        }
                        return text;
                    } catch (S7CommPlusException e) {
                        LOG.fine("Decompression failed at offset " + i + ": " + e.getMessage());
                    }
                    break; // only the first occurrence of each magic, as in s7commplus
                }
            }
        }
        return null;
    }

    /** Parses XML with DTDs and external entities refused. */
    static Document parseXml(String text) throws S7CommPlusException {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            // an unbound namespace prefix is an error, as in ElementTree
            factory.setNamespaceAware(true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setErrorHandler(new org.xml.sax.helpers.DefaultHandler());
            return builder.parse(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw new S7CommPlusException("Not well-formed XML: " + e.getMessage(), e);
        }
    }
}
