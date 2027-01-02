package io.github.gijzelaerr.s7commplus;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The text lists of a PLC ({@link Client#getTextLists}), which alarm texts use.
 *
 * @param languages the Windows LCIDs of the project languages
 * @param lists the text lists, each in one language
 * @param names the numbers of the lists with a known name. The PLC names only its system
 *     diagnostics lists; {@link #withName} adds your own, to have {@code %t#<name>} filled in
 */
public record TextLists(List<Long> languages, List<TextList> lists, Map<String, Integer> names) {
    /**
     * The numbers TIA Portal gives the text lists of ProDiag supervisions.
     * Source: dotnetprojects/S7CommPlusDriver, S7CommPlusTextLists.cs.
     */
    static final Map<String, Integer> PRODIAG_NAMES;

    static {
        Map<String, Integer> names = new LinkedHashMap<>();
        names.put("SYSTEM_Global_ProDiag_SupervisionCategories", 0x8200);
        names.put("SYSTEM_Global_ProDiag_SupervisionSubCategories1", 0x8201);
        names.put("SYSTEM_Global_ProDiag_SupervisionSubCategories2", 0x8202);
        names.put("SYSTEM_Global_ProDiag_SupervisionTypes", 0x8203);
        PRODIAG_NAMES = Collections.unmodifiableMap(names);
    }

    /**
     * A text list in one language.
     *
     * @param number the number alarm texts use as {@code %t#<number>K}
     * @param languageId the Windows LCID of the texts, 0 for texts of no language
     * @param texts the text of each value
     */
    public record TextList(int number, long languageId, Map<Integer, String> texts) {
        public TextList {
            texts = Collections.unmodifiableMap(new LinkedHashMap<>(texts));
        }
    }

    public TextLists {
        languages = List.copyOf(languages);
        lists = List.copyOf(lists);
        names = Collections.unmodifiableMap(new LinkedHashMap<>(names));
    }

    /** These lists with a name for list {@code number}. */
    public TextLists withName(String name, int number) {
        Map<String, Integer> more = new LinkedHashMap<>(names);
        more.put(name, number);
        return new TextLists(languages, lists, more);
    }

    /**
     * The text of {@code value} in the list with a number, or null. A text missing in the
     * language is looked up in the list of no language.
     */
    public String find(long number, long value, long languageId) {
        for (long language : new long[] {languageId, 0}) {
            for (TextList list : lists) {
                if (list.number() == number && list.languageId() == language) {
                    String text = value >= 0 && value <= 0xffff ? list.texts().get((int) value) : null;
                    if (text != null) {
                        return text;
                    }
                    break;
                }
            }
        }
        return null;
    }

    /** {@link #find(long, long, long)} for a list with a name. */
    public String find(String name, long value, long languageId) {
        Integer number = names.get(name);
        return number == null ? null : find((long) number, value, languageId);
    }
}
