package org.kost.nmap.android.networkmapper;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Parses Nmap's bundled scripts/script.db into searchable NSE script entries
 * and manages --script=... flags in user target arguments.
 */
public final class NseScriptCatalog {
    private static final Pattern ENTRY_PATTERN = Pattern.compile(
            "filename\\s*=\\s*\"([^\"]+)\".*?categories\\s*=\\s*\\{([^}]*)\\}");
    private static final Pattern QUOTED_PATTERN = Pattern.compile("\"([^\"]+)\"");

    public static final class ScriptEntry {
        public final String name;
        public final String filename;
        public final List<String> categories;

        public ScriptEntry(String filename, List<String> categories) {
            this.filename = filename;
            this.name = filename.endsWith(".nse")
                    ? filename.substring(0, filename.length() - 4)
                    : filename;
            this.categories = Collections.unmodifiableList(categories);
        }

        public String getCategoriesSummary() {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < categories.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(categories.get(i));
            }
            return sb.toString();
        }
    }

    private NseScriptCatalog() {
    }

    public static List<ScriptEntry> loadFromDataDir(File dataDir) {
        if (dataDir == null) {
            return Collections.emptyList();
        }
        File scriptDb = new File(new File(dataDir, "scripts"), "script.db");
        if (!scriptDb.isFile()) {
            return Collections.emptyList();
        }
        try (Reader reader = new InputStreamReader(new FileInputStream(scriptDb), StandardCharsets.UTF_8)) {
            return parse(reader);
        } catch (IOException e) {
            return Collections.emptyList();
        }
    }

    public static List<ScriptEntry> parse(Reader reader) throws IOException {
        List<ScriptEntry> entries = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(reader)) {
            String line;
            while ((line = br.readLine()) != null) {
                Matcher m = ENTRY_PATTERN.matcher(line);
                if (!m.find()) {
                    continue;
                }
                String filename = m.group(1);
                String catBlock = m.group(2);
                if (filename == null || filename.isEmpty()) {
                    continue;
                }
                List<String> cats = new ArrayList<>();
                if (catBlock != null) {
                    Matcher cm = QUOTED_PATTERN.matcher(catBlock);
                    while (cm.find()) {
                        String c = cm.group(1);
                        if (c != null && !c.isEmpty()) {
                            cats.add(c);
                        }
                    }
                }
                entries.add(new ScriptEntry(filename, cats));
            }
        }
        Collections.sort(entries, Comparator.comparing(e -> e.name));
        return entries;
    }

    public static List<String> extractCategories(List<ScriptEntry> entries) {
        Set<String> cats = new TreeSet<>();
        for (ScriptEntry e : entries) {
            cats.addAll(e.categories);
        }
        return new ArrayList<>(cats);
    }

    public static List<ScriptEntry> filter(List<ScriptEntry> all, String query, String category) {
        String lowerQuery = query != null ? query.trim().toLowerCase(Locale.US) : "";
        boolean filterCat = category != null && !category.isEmpty() && !"All".equalsIgnoreCase(category);
        List<ScriptEntry> out = new ArrayList<>();
        for (ScriptEntry e : all) {
            if (filterCat && !e.categories.contains(category)) {
                continue;
            }
            if (!lowerQuery.isEmpty()) {
                boolean nameMatch = e.name.toLowerCase(Locale.US).contains(lowerQuery);
                boolean catMatch = false;
                if (!nameMatch) {
                    for (String c : e.categories) {
                        if (c.toLowerCase(Locale.US).contains(lowerQuery)) {
                            catMatch = true;
                            break;
                        }
                    }
                }
                if (!nameMatch && !catMatch) {
                    continue;
                }
            }
            out.add(e);
        }
        return out;
    }

    /**
     * Extracts any currently listed simple script names from --script=... or --script <val>
     * inside the target input string.
     */
    public static Set<String> extractSelectedScripts(String currentInput) {
        Set<String> selected = new LinkedHashSet<>();
        List<String> tokens = ProcessUtil.splitArgs(currentInput);
        for (int i = 0; i < tokens.size(); i++) {
            String tok = tokens.get(i);
            String val = null;
            if (tok.startsWith("--script=")) {
                val = tok.substring("--script=".length());
            } else if ("--script".equals(tok) && i + 1 < tokens.size()) {
                val = tokens.get(++i);
            }
            if (val != null && !val.isEmpty()) {
                for (String part : val.split(",")) {
                    String trimmed = part.trim();
                    if (!trimmed.isEmpty()) {
                        selected.add(trimmed);
                    }
                }
            }
        }
        return selected;
    }

    /**
     * Replaces or inserts --script=s1,s2,... in the user's target input while preserving
     * all other flags and target hosts.
     */
    public static String applyScriptSelection(String currentInput, List<String> selectedScripts) {
        List<String> tokens = ProcessUtil.splitArgs(currentInput);
        List<String> cleaned = new ArrayList<>();
        for (int i = 0; i < tokens.size(); i++) {
            String tok = tokens.get(i);
            if (tok.startsWith("--script=")) {
                continue;
            }
            if ("--script".equals(tok)) {
                if (i + 1 < tokens.size()) {
                    i++;
                }
                continue;
            }
            cleaned.add(tok);
        }

        if (selectedScripts != null && !selectedScripts.isEmpty()) {
            StringBuilder scriptVal = new StringBuilder();
            for (int i = 0; i < selectedScripts.size(); i++) {
                if (i > 0) scriptVal.append(',');
                scriptVal.append(selectedScripts.get(i));
            }
            cleaned.add(0, "--script=" + scriptVal);
        }

        return ProcessUtil.formatCommandForDisplay(cleaned);
    }
}
