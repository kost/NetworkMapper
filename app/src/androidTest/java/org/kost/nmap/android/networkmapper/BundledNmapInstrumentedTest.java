package org.kost.nmap.android.networkmapper;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

@RunWith(AndroidJUnit4.class)
public class BundledNmapInstrumentedTest {

    private Context getContext() {
        return InstrumentationRegistry.getInstrumentation().getTargetContext();
    }

    @Test
    public void bundledBinariesExistAndAreExecutable() {
        Context ctx = getContext();
        for (ScanTool tool : ScanTool.values()) {
            File bin = new File(tool.getBinaryPath(ctx));
            assertTrue("Missing binary: " + bin, bin.isFile());
            assertTrue("Binary not executable: " + bin, bin.canExecute());
        }
    }

    @Test
    public void assetsExtractAndMarkUpToDate() throws Exception {
        Context ctx = getContext();
        File dataDir = NmapAssetUtil.ensureDataExtracted(ctx, null);
        assertTrue(dataDir.isDirectory());
        assertTrue(new File(dataDir, "nmap-services").isFile());
        assertTrue(new File(dataDir, "nse_main.lua").isFile());
        assertTrue(new File(dataDir, "scripts/script.db").isFile());
        assertTrue(new File(dataDir, "ca-bundle.crt").isFile());
        assertTrue(NmapAssetUtil.isDataUpToDate(ctx));
    }

    @Test
    public void allThreeBundledToolsRunVersion() throws Exception {
        Context ctx = getContext();

        String nmapOut = runAndCollect(Arrays.asList(ScanTool.NMAP.getBinaryPath(ctx), "--version"));
        assertTrue("Unexpected nmap --version output: " + nmapOut, nmapOut.contains("Nmap version"));
        assertTrue("Expected OpenSSL compiled in: " + nmapOut, nmapOut.contains("openssl-"));

        String ncatOut = runAndCollect(Arrays.asList(ScanTool.NCAT.getBinaryPath(ctx), "--version"));
        assertTrue("Unexpected ncat --version output: " + ncatOut, ncatOut.contains("Ncat: Version"));

        String npingOut = runAndCollect(Arrays.asList(ScanTool.NPING.getBinaryPath(ctx), "--version"));
        assertTrue("Unexpected nping --version output: " + npingOut, npingOut.contains("Nping version"));
    }

    @Test
    public void nmapExecutesLoopbackScanWithBundledDatadir() throws Exception {
        Context ctx = getContext();
        File dataDir = NmapAssetUtil.ensureDataExtracted(ctx, null);
        String out = runAndCollect(Arrays.asList(
                ScanTool.NMAP.getBinaryPath(ctx),
                "--datadir", dataDir.getAbsolutePath(),
                "-n", "-sT", "-p", "1", "127.0.0.1"
        ));
        assertTrue("Expected Nmap completion banner: " + out, out.contains("Nmap done:"));
    }

    @Test
    public void scanHistoryStoreRoundTrip() {
        Context ctx = getContext();
        String marker = "test-target-" + System.currentTimeMillis();
        ScanHistoryStore.add(ctx, ScanTool.NMAP, "Quick", marker, "nmap -T4 -F " + marker, "ok\n", 123L, false);

        List<ScanHistoryStore.Entry> entries = ScanHistoryStore.loadAll(ctx);
        assertFalse(entries.isEmpty());
        ScanHistoryStore.Entry first = entries.get(0);
        assertEquals(marker, first.target);
        assertEquals(ScanTool.NMAP, first.tool);

        ScanHistoryStore.deleteById(ctx, first.id);
        for (ScanHistoryStore.Entry e : ScanHistoryStore.loadAll(ctx)) {
            assertFalse(first.id.equals(e.id));
        }
    }

    private String runAndCollect(List<String> argv) throws Exception {
        ProcessUtil.RunningProcess proc = ProcessUtil.RunningProcess.start(argv, false);
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(proc.getProcess().getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append('\n');
            }
        }
        int exit = proc.getProcess().waitFor();
        assertEquals("Non-zero exit code for " + argv + ": " + sb, 0, exit);
        return sb.toString();
    }
}
