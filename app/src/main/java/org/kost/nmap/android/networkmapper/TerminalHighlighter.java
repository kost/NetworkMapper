package org.kost.nmap.android.networkmapper;

import android.graphics.Color;
import android.graphics.Typeface;
import android.text.Spannable;
import android.text.SpannableStringBuilder;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Syntax highlighting and in-output search match highlighting for Nmap/Nping/Ncat terminal output.
 */
public final class TerminalHighlighter {
    private static final int MAX_HIGHLIGHT_CHARS = 256 * 1024;

    static final int COLOR_HOST = 0xFF4FD8EB;
    static final int COLOR_OPEN = 0xFF6EE7B7;
    static final int COLOR_FILTERED = 0xFFFCD34D;
    static final int COLOR_CLOSED = 0xFF94A3B8;
    static final int COLOR_SCRIPT = 0xFF93C5FD;
    static final int COLOR_BANNER = 0xFF7DD3FC;
    static final int COLOR_ERROR = 0xFFFCA5A5;
    static final int COLOR_SENT = 0xFFA7F3D0;
    static final int COLOR_MATCH_BG = 0x66FACC15;
    static final int COLOR_ACTIVE_MATCH_BG = 0xFFF59E0B;

    private static final Pattern PORT_LINE = Pattern.compile("^\\d+/(tcp|udp|sctp|ip)\\s+.*");

    public enum LineKind {
        NORMAL,
        HOST_HEADER,
        PORT_OPEN,
        PORT_FILTERED,
        PORT_CLOSED,
        NSE_SCRIPT,
        BANNER,
        ERROR,
        SENT_INPUT
    }

    private TerminalHighlighter() {
    }

    public static LineKind classifyLine(String line) {
        if (line == null || line.isEmpty()) {
            return LineKind.NORMAL;
        }
        if (line.startsWith("Nmap scan report for ")) {
            return LineKind.HOST_HEADER;
        }
        if (line.startsWith("> ")) {
            return LineKind.SENT_INPUT;
        }
        if (line.startsWith("|") || line.startsWith("|_")) {
            return LineKind.NSE_SCRIPT;
        }
        if (PORT_LINE.matcher(line).matches()) {
            String lower = line.toLowerCase(Locale.US);
            if (lower.contains("open|filtered") || lower.contains("filtered")) {
                return LineKind.PORT_FILTERED;
            }
            if (lower.contains("open")) {
                return LineKind.PORT_OPEN;
            }
            if (lower.contains("closed")) {
                return LineKind.PORT_CLOSED;
            }
        }
        if (line.startsWith("Starting Nmap")
                || line.startsWith("Nmap done:")
                || line.startsWith("Executing:")
                || line.startsWith("Host is up")
                || line.startsWith("PORT ")
                || line.startsWith("Ncat:")
                || line.startsWith("Starting Nping")
                || line.startsWith("Nping done:")) {
            return LineKind.BANNER;
        }
        String lower = line.toLowerCase(Locale.US);
        if (lower.contains("warning:")
                || lower.contains("error")
                || lower.contains("quitting!")
                || lower.contains("requires root")
                || lower.contains("failed")) {
            return LineKind.ERROR;
        }
        return LineKind.NORMAL;
    }

    /**
     * Returns all start offsets of case-insensitive matches of query within text.
     */
    public static List<Integer> findMatchOffsets(String text, String query) {
        List<Integer> offsets = new ArrayList<>();
        if (text == null || text.isEmpty() || query == null || query.isEmpty()) {
            return offsets;
        }
        String lowerText = text.toLowerCase(Locale.US);
        String lowerQuery = query.toLowerCase(Locale.US);
        int qLen = lowerQuery.length();
        int idx = 0;
        while ((idx = lowerText.indexOf(lowerQuery, idx)) >= 0) {
            offsets.add(idx);
            idx += qLen;
        }
        return offsets;
    }

    /**
     * Highlights syntax (for outputs under MAX_HIGHLIGHT_CHARS) and overlays search matches.
     */
    public static CharSequence format(String text, String query, int activeMatchIndex, List<Integer> outMatchOffsets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        SpannableStringBuilder ssb = new SpannableStringBuilder(text);

        if (text.length() <= MAX_HIGHLIGHT_CHARS) {
            int start = 0;
            int len = text.length();
            while (start < len) {
                int nl = text.indexOf('\n', start);
                int end = nl >= 0 ? nl : len;
                if (end > start) {
                    String line = text.substring(start, end);
                    applyLineStyle(ssb, start, end, classifyLine(line));
                }
                start = end + 1;
            }
        }

        if (query != null && !query.isEmpty()) {
            List<Integer> matches = outMatchOffsets != null ? outMatchOffsets : findMatchOffsets(text, query);
            int qLen = query.length();
            for (int i = 0; i < matches.size(); i++) {
                int mStart = matches.get(i);
                int mEnd = Math.min(text.length(), mStart + qLen);
                if (i == activeMatchIndex) {
                    ssb.setSpan(new BackgroundColorSpan(COLOR_ACTIVE_MATCH_BG),
                            mStart, mEnd, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                    ssb.setSpan(new ForegroundColorSpan(Color.BLACK),
                            mStart, mEnd, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                } else {
                    ssb.setSpan(new BackgroundColorSpan(COLOR_MATCH_BG),
                            mStart, mEnd, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                }
            }
        }

        return ssb;
    }

    private static void applyLineStyle(SpannableStringBuilder ssb, int start, int end, LineKind kind) {
        switch (kind) {
            case HOST_HEADER:
                ssb.setSpan(new ForegroundColorSpan(COLOR_HOST), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                ssb.setSpan(new StyleSpan(Typeface.BOLD), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                break;
            case PORT_OPEN:
                ssb.setSpan(new ForegroundColorSpan(COLOR_OPEN), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                ssb.setSpan(new StyleSpan(Typeface.BOLD), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                break;
            case PORT_FILTERED:
                ssb.setSpan(new ForegroundColorSpan(COLOR_FILTERED), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                break;
            case PORT_CLOSED:
                ssb.setSpan(new ForegroundColorSpan(COLOR_CLOSED), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                break;
            case NSE_SCRIPT:
                ssb.setSpan(new ForegroundColorSpan(COLOR_SCRIPT), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                break;
            case BANNER:
                ssb.setSpan(new ForegroundColorSpan(COLOR_BANNER), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                break;
            case ERROR:
                ssb.setSpan(new ForegroundColorSpan(COLOR_ERROR), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                break;
            case SENT_INPUT:
                ssb.setSpan(new ForegroundColorSpan(COLOR_SENT), start, end, Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                break;
            case NORMAL:
            default:
                break;
        }
    }
}
