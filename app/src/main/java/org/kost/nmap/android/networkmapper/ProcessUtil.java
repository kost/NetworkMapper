package org.kost.nmap.android.networkmapper;

import android.os.Build;
import android.util.Log;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Process execution, argument tokenization, cancellation, and root detection utilities.
 */
public class ProcessUtil {
    private static final String TAG = "NetworkMapper";
    private static final String ROOT_PID_PREFIX = "__NM_PID__=";
    private static final long ROOT_CHECK_TIMEOUT_MS = 3000L;

    /**
     * Splits a command-line string into argv tokens respecting single quotes,
     * double quotes (with \" and \\ escapes), and backslash escapes outside quotes.
     */
    public static List<String> splitArgs(String input) {
        List<String> args = new ArrayList<>();
        if (input == null || input.isEmpty()) {
            return args;
        }

        StringBuilder current = new StringBuilder();
        boolean inSingle = false;
        boolean inDouble = false;
        boolean hasToken = false;

        int len = input.length();
        for (int i = 0; i < len; i++) {
            char c = input.charAt(i);
            if (inSingle) {
                if (c == '\'') {
                    inSingle = false;
                } else {
                    current.append(c);
                }
            } else if (inDouble) {
                if (c == '"') {
                    inDouble = false;
                } else if (c == '\\' && i + 1 < len) {
                    char next = input.charAt(i + 1);
                    if (next == '"' || next == '\\') {
                        current.append(next);
                        i++;
                    } else {
                        current.append(c);
                    }
                } else {
                    current.append(c);
                }
            } else {
                if (Character.isWhitespace(c)) {
                    if (hasToken) {
                        args.add(current.toString());
                        current.setLength(0);
                        hasToken = false;
                    }
                } else if (c == '\'') {
                    inSingle = true;
                    hasToken = true;
                } else if (c == '"') {
                    inDouble = true;
                    hasToken = true;
                } else if (c == '\\' && i + 1 < len) {
                    current.append(input.charAt(++i));
                    hasToken = true;
                } else {
                    current.append(c);
                    hasToken = true;
                }
            }
        }

        if (hasToken) {
            args.add(current.toString());
        }
        return args;
    }

    /**
     * Formats an argv list for display in the output log.
     */
    public static String formatCommandForDisplay(List<String> argv) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < argv.size(); i++) {
            if (i > 0) {
                sb.append(' ');
            }
            String arg = argv.get(i);
            if (needsDisplayQuoting(arg)) {
                sb.append(NmapBinUtil.shellQuote(arg));
            } else {
                sb.append(arg);
            }
        }
        return sb.toString();
    }

    private static boolean needsDisplayQuoting(String arg) {
        if (arg.isEmpty()) {
            return true;
        }
        for (int i = 0; i < arg.length(); i++) {
            char c = arg.charAt(i);
            if (Character.isWhitespace(c) || c == '\'' || c == '"' || c == '(' || c == ')'
                    || c == ';' || c == '&' || c == '|' || c == '$' || c == '`') {
                return true;
            }
        }
        return false;
    }

    /**
     * Checks whether root access via `su` is available. Must be called off the UI thread.
     */
    public static boolean canRunRootCommands() {
        Process suProcess = null;
        Thread timeoutThread = null;
        try {
            ProcessBuilder pb = new ProcessBuilder("su", "-c", "id");
            pb.redirectErrorStream(true);
            suProcess = pb.start();
            try {
                suProcess.getOutputStream().close();
            } catch (IOException ignored) {
            }

            final Process procRef = suProcess;
            timeoutThread = new Thread(() -> {
                try {
                    Thread.sleep(ROOT_CHECK_TIMEOUT_MS);
                    destroyProcess(procRef);
                } catch (InterruptedException ignored) {
                }
            }, "RootCheckTimeout");
            timeoutThread.setDaemon(true);
            timeoutThread.start();

            boolean gotRoot = false;
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(suProcess.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.contains("uid=0")) {
                        gotRoot = true;
                    }
                }
            }

            suProcess.waitFor();
            return gotRoot;
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        } finally {
            if (timeoutThread != null) {
                timeoutThread.interrupt();
            }
            if (suProcess != null) {
                destroyProcess(suProcess);
            }
        }
    }

    private static void destroyProcess(Process process) {
        if (process == null) {
            return;
        }
        process.destroy();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            try {
                if (!process.waitFor(400, TimeUnit.MILLISECONDS)) {
                    process.destroyForcibly();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                process.destroyForcibly();
            }
        }
    }

    /**
     * Handle for a running scan process supporting direct argv execution (non-root)
     * and safe shell-quoted `su -c` execution (root) with clean cancellation.
     */
    public static final class RunningProcess {
        private final Process process;
        private final boolean asRoot;
        private final Object stdinLock = new Object();
        private boolean stdinClosed;
        private volatile Integer rootPid;
        private volatile boolean cancelled;

        private RunningProcess(Process process, boolean asRoot, boolean stdinClosed) {
            this.process = process;
            this.asRoot = asRoot;
            this.stdinClosed = stdinClosed;
        }

        public static RunningProcess start(List<String> argv, boolean asRoot) throws IOException {
            return start(argv, asRoot, false);
        }

        public static RunningProcess start(List<String> argv, boolean asRoot, boolean keepStdinOpen) throws IOException {
            ProcessBuilder pb;
            if (!asRoot) {
                pb = new ProcessBuilder(argv);
            } else {
                StringBuilder cmd = new StringBuilder("printf '");
                cmd.append(ROOT_PID_PREFIX).append("%s\\n' $$; exec");
                for (String arg : argv) {
                    cmd.append(' ').append(NmapBinUtil.shellQuote(arg));
                }
                pb = new ProcessBuilder("su", "-c", cmd.toString());
            }
            pb.redirectErrorStream(true);
            Process p = pb.start();
            boolean closed = false;
            if (!keepStdinOpen) {
                try {
                    p.getOutputStream().close();
                } catch (IOException ignored) {
                }
                closed = true;
            }
            return new RunningProcess(p, asRoot, closed);
        }

        public Process getProcess() {
            return process;
        }

        public boolean isCancelled() {
            return cancelled;
        }

        public void sendInput(String line, boolean crlf) throws IOException {
            synchronized (stdinLock) {
                if (stdinClosed) {
                    throw new IOException("Process stdin is already closed");
                }
                OutputStream os = process.getOutputStream();
                String payload = (line != null ? line : "") + (crlf ? "\r\n" : "\n");
                os.write(payload.getBytes(StandardCharsets.UTF_8));
                os.flush();
            }
        }

        public void closeStdin() {
            synchronized (stdinLock) {
                if (stdinClosed) {
                    return;
                }
                stdinClosed = true;
                try {
                    process.getOutputStream().close();
                } catch (IOException ignored) {
                }
            }
        }

        /**
         * Captures the internal root-PID sentinel line if present.
         * Returns true if the line was an internal sentinel and should not be shown to the user.
         */
        public boolean consumeSentinelLine(String line) {
            if (asRoot && rootPid == null && line != null && line.startsWith(ROOT_PID_PREFIX)) {
                try {
                    rootPid = Integer.parseInt(line.substring(ROOT_PID_PREFIX.length()).trim());
                } catch (NumberFormatException ignored) {
                }
                return true;
            }
            return false;
        }

        /**
         * Cancels the running scan cleanly. Safe to call from a background thread.
         */
        public void cancel() {
            cancelled = true;
            closeStdin();
            if (asRoot) {
                Integer pid = rootPid;
                if (pid != null && pid > 0) {
                    killRootPid(pid);
                }
            }
            destroyProcess(process);
        }

        private static void killRootPid(int pid) {
            Process killProc = null;
            try {
                String killCmd = "kill -TERM " + pid + " 2>/dev/null; sleep 0.3; kill -KILL " + pid + " 2>/dev/null";
                ProcessBuilder pb = new ProcessBuilder("su", "-c", killCmd);
                pb.redirectErrorStream(true);
                killProc = pb.start();
                try {
                    killProc.getOutputStream().close();
                } catch (IOException ignored) {
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    killProc.waitFor(2, TimeUnit.SECONDS);
                } else {
                    killProc.waitFor();
                }
            } catch (IOException | InterruptedException e) {
                if (e instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                Log.w(TAG, "Error killing root scan process " + pid, e);
            } finally {
                if (killProc != null) {
                    destroyProcess(killProc);
                }
            }
        }
    }
}
