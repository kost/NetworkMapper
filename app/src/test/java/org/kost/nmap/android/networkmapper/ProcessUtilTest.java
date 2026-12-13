package org.kost.nmap.android.networkmapper;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;

public class ProcessUtilTest {

    @Test
    public void splitArgs_emptyAndWhitespace() {
        assertEquals(Collections.emptyList(), ProcessUtil.splitArgs(null));
        assertEquals(Collections.emptyList(), ProcessUtil.splitArgs(""));
        assertEquals(Collections.emptyList(), ProcessUtil.splitArgs("   \t\n  "));
    }

    @Test
    public void splitArgs_basicTokens() {
        assertEquals(
                Arrays.asList("-sT", "-p", "22,80,443", "192.168.1.0/24"),
                ProcessUtil.splitArgs("  -sT   -p 22,80,443\t192.168.1.0/24 "));
    }

    @Test
    public void splitArgs_preservesQuotedNseExpression() {
        String cmd = "-sS -T4 \"--script=default or (discovery and safe)\" 10.0.0.1";
        assertEquals(
                Arrays.asList("-sS", "-T4", "--script=default or (discovery and safe)", "10.0.0.1"),
                ProcessUtil.splitArgs(cmd));
    }

    @Test
    public void splitArgs_singleQuotesAndEscapes() {
        assertEquals(
                Arrays.asList("--script-args", "http.useragent=Mozilla 5.0", "a\"b", "foo bar"),
                ProcessUtil.splitArgs("--script-args 'http.useragent=Mozilla 5.0' \"a\\\"b\" foo\\ bar"));
    }

    @Test
    public void formatCommandForDisplay_quotesOnlySpecialArgs() {
        List<String> argv = Arrays.asList(
                "nmap",
                "-T4",
                "--script=default or (safe)",
                "192.168.8.20");
        assertEquals(
                "nmap -T4 '--script=default or (safe)' 192.168.8.20",
                ProcessUtil.formatCommandForDisplay(argv));
    }
}
