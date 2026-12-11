package io.github.begdebekir.burp.resetpoison;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Collaborator interactions collected during a run, keyed by interaction id. Only the first interaction of each type
 * is kept per id (a client may report the same interaction on every poll), so memory stays bounded.
 */
public final class Hits {
    private final Map<String, LinkedHashMap<String, String>> byId = new ConcurrentHashMap<>();

    /** Records an interaction of {@code type} at {@code time} for payload {@code id}. */
    public void add(String id, String type, String time) {
        if (id == null || id.isEmpty()) return;
        LinkedHashMap<String, String> m = byId.computeIfAbsent(id.toLowerCase(Locale.ROOT), k -> new LinkedHashMap<>());
        synchronized (m) {
            m.putIfAbsent(type == null ? "?" : type, time == null ? "" : time);
        }
    }

    public boolean has(String id) {
        return id != null && byId.containsKey(id.toLowerCase(Locale.ROOT));
    }

    /** "HTTP at 12:00:01, DNS at 12:00:00" or "—" when nothing arrived. */
    public String summary(String id) {
        LinkedHashMap<String, String> m = id == null ? null : byId.get(id.toLowerCase(Locale.ROOT));
        if (m == null) return "—";
        StringBuilder sb = new StringBuilder();
        synchronized (m) {
            for (Map.Entry<String, String> e : m.entrySet()) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(e.getKey());
                if (!e.getValue().isEmpty()) sb.append(" at ").append(e.getValue());
            }
        }
        return sb.toString();
    }

    /** True when every given id has at least one interaction. */
    public boolean all(Iterable<String> ids) {
        boolean any = false;
        for (String id : ids) {
            any = true;
            if (!has(id)) return false;
        }
        return any;
    }
}
