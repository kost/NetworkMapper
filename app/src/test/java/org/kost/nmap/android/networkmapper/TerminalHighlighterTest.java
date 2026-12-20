package org.kost.nmap.android.networkmapper;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class TerminalHighlighterTest {

    @Test
    public void classifyLine_recognizesAllSyntaxCategories() {
        assertEquals(TerminalHighlighter.LineKind.HOST_HEADER,
                TerminalHighlighter.classifyLine("Nmap scan report for frame.lan (192.168.8.20)"));
        assertEquals(TerminalHighlighter.LineKind.PORT_OPEN,
                TerminalHighlighter.classifyLine("22/tcp   open  ssh     OpenSSH 9.6"));
        assertEquals(TerminalHighlighter.LineKind.PORT_FILTERED,
                TerminalHighlighter.classifyLine("443/tcp  open|filtered https"));
        assertEquals(TerminalHighlighter.LineKind.PORT_CLOSED,
                TerminalHighlighter.classifyLine("81/tcp   closed hosts2-ns"));
        assertEquals(TerminalHighlighter.LineKind.NSE_SCRIPT,
                TerminalHighlighter.classifyLine("|_http-title: Welcome"));
        assertEquals(TerminalHighlighter.LineKind.BANNER,
                TerminalHighlighter.classifyLine("Starting Nmap 7.993 ( https://nmap.org )"));
        assertEquals(TerminalHighlighter.LineKind.ERROR,
                TerminalHighlighter.classifyLine("WARNING: You requested a scan type which requires root privileges."));
        assertEquals(TerminalHighlighter.LineKind.SENT_INPUT,
                TerminalHighlighter.classifyLine("> GET / HTTP/1.0"));
        assertEquals(TerminalHighlighter.LineKind.NORMAL,
                TerminalHighlighter.classifyLine("Not shown: 991 closed tcp ports"));
    }

    @Test
    public void findMatchOffsets_isCaseInsensitiveAndNonOverlapping() {
        List<Integer> offsets = TerminalHighlighter.findMatchOffsets("SSH on 22/tcp, ssh-hostkey, OpenSSH", "ssh");
        assertEquals(Arrays.asList(0, 15, 32), offsets);

        assertTrue(TerminalHighlighter.findMatchOffsets("hello world", "").isEmpty());
        assertTrue(TerminalHighlighter.findMatchOffsets("", "hello").isEmpty());
        assertTrue(TerminalHighlighter.findMatchOffsets("hello world", "xyz").isEmpty());
    }
}
