package org.kost.nmap.android.networkmapper;

import org.junit.Test;

import java.io.StringReader;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class NseScriptCatalogTest {

    private static final String SAMPLE_DB =
            "Entry { filename = \"http-title.nse\", categories = { \"default\", \"discovery\", \"safe\", } }\n"
            + "Entry { filename = \"ssl-cert.nse\", categories = { \"default\", \"safe\", } }\n"
            + "Entry { filename = \"smb-vuln-ms17-010.nse\", categories = { \"intrusive\", \"vuln\", } }\n";

    @Test
    public void parse_extractsSortedScriptsAndCategories() throws Exception {
        List<NseScriptCatalog.ScriptEntry> entries = NseScriptCatalog.parse(new StringReader(SAMPLE_DB));
        assertEquals(3, entries.size());
        assertEquals("http-title", entries.get(0).name);
        assertEquals("smb-vuln-ms17-010", entries.get(1).name);
        assertEquals("ssl-cert", entries.get(2).name);

        List<String> cats = NseScriptCatalog.extractCategories(entries);
        assertEquals(Arrays.asList("default", "discovery", "intrusive", "safe", "vuln"), cats);
    }

    @Test
    public void filter_appliesQueryAndCategory() throws Exception {
        List<NseScriptCatalog.ScriptEntry> entries = NseScriptCatalog.parse(new StringReader(SAMPLE_DB));
        assertEquals(2, NseScriptCatalog.filter(entries, "", "safe").size());
        assertEquals(1, NseScriptCatalog.filter(entries, "ssl", "safe").size());
        assertEquals(1, NseScriptCatalog.filter(entries, "vuln", "All").size());
        assertTrue(NseScriptCatalog.filter(entries, "nonexistent", "All").isEmpty());
    }

    @Test
    public void extractAndApplyScriptSelection_roundTripsCleanly() {
        Set<String> parsed = NseScriptCatalog.extractSelectedScripts("--script=http-title,ssl-cert 192.168.1.1");
        assertEquals(new LinkedHashSet<>(Arrays.asList("http-title", "ssl-cert")), parsed);

        Set<String> parsedSeparate = NseScriptCatalog.extractSelectedScripts("-p 443 --script ssl-cert 192.168.1.1");
        assertEquals(Collections.singleton("ssl-cert"), parsedSeparate);

        String added = NseScriptCatalog.applyScriptSelection("192.168.1.1", Arrays.asList("http-title", "ssl-cert"));
        assertEquals("--script=http-title,ssl-cert 192.168.1.1", added);

        String replaced = NseScriptCatalog.applyScriptSelection(
                "--script=old-script -p 80 192.168.1.1", Collections.singletonList("http-title"));
        assertEquals("--script=http-title -p 80 192.168.1.1", replaced);

        String cleared = NseScriptCatalog.applyScriptSelection(
                "--script=http-title 192.168.1.1", Collections.emptyList());
        assertEquals("192.168.1.1", cleared);
    }
}
