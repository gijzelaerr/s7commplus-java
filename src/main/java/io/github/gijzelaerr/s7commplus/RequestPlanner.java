package io.github.gijzelaerr.s7commplus;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/** Splits a batch over requests that fit the item and byte limits (s7commplus {@code _request_chunks}). */
final class RequestPlanner {
    private RequestPlanner() {}

    /** One request: its items and payload. */
    record Chunk<T>(List<T> items, byte[] payload, int start) {}

    /**
     * Splits {@code items}, in order, into requests of at most {@code maxItems} items ({@code <= 0}:
     * no cap) whose frame, the payload plus {@code overhead}, stays within {@code maxRequestBytes}
     * ({@code <= 0}: no limit). Every payload is built before the caller sends the first, so an
     * item too large for a request on its own fails before anything reaches the PLC.
     *
     * @throws IllegalArgumentException if one item alone needs a frame over {@code maxRequestBytes}
     */
    static <T> List<Chunk<T>> plan(List<T> items, int maxItems, int maxRequestBytes, int overhead,
            Function<List<T>, byte[]> build) {
        List<Chunk<T>> requests = new ArrayList<>();
        if (items.isEmpty()) {
            return requests;
        }
        int cap = maxItems > 0 ? maxItems : items.size();
        if (maxRequestBytes <= 0) {
            for (int start = 0; start < items.size(); start += cap) {
                List<T> chunk = List.copyOf(items.subList(start, Math.min(items.size(), start + cap)));
                requests.add(new Chunk<>(chunk, build.apply(chunk), start));
            }
            return requests;
        }
        int budget = maxRequestBytes - overhead;
        int[] single = new int[items.size()];
        for (int i = 0; i < items.size(); i++) {
            single[i] = build.apply(List.of(items.get(i))).length;
        }
        // a payload is a fixed part plus one encoding per item, so two one-item payloads count the
        // fixed part twice; the estimate leaves out a growing VLQ count, which the check below trims
        int fixed = items.size() > 1 ? single[0] + single[1] - build.apply(List.of(items.get(0), items.get(1))).length : 0;
        int start = 0;
        while (start < items.size()) {
            int end = start + 1;
            int estimate = single[start];
            while (end < items.size() && end - start < cap && estimate + single[end] - fixed <= budget) {
                estimate += single[end] - fixed;
                end++;
            }
            List<T> chunk = new ArrayList<>(items.subList(start, end));
            byte[] payload = build.apply(chunk);
            while (payload.length > budget && chunk.size() > 1) {
                chunk.remove(chunk.size() - 1);
                payload = build.apply(chunk);
            }
            if (payload.length > budget) {
                throw new IllegalArgumentException(String.format("item %d alone needs a %d-byte request, over "
                        + "maxRequestBytes=%d; split the value or raise maxRequestBytes", start + 1, payload.length + overhead,
                        maxRequestBytes));
            }
            requests.add(new Chunk<>(List.copyOf(chunk), payload, start));
            start += chunk.size();
        }
        return requests;
    }
}
