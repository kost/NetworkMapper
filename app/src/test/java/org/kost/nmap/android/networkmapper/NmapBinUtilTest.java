package org.kost.nmap.android.networkmapper;

import org.junit.Test;

import static org.junit.Assert.assertEquals;

public class NmapBinUtilTest {

    @Test
    public void shellQuote_preservesAndroid11RandomizedPaths() {
        String path = "/data/app/~~5leiF_Pb-P1AuJKOAQSzFQ==/org.kost.nmap.android.networkmapper-XRyb==/lib/arm64/libnmap.so";
        assertEquals("'" + path + "'", NmapBinUtil.shellQuote(path));
    }

    @Test
    public void shellQuote_escapesSingleQuotes() {
        assertEquals("'it'\\''s safe; rm -rf /'", NmapBinUtil.shellQuote("it's safe; rm -rf /"));
    }
}
