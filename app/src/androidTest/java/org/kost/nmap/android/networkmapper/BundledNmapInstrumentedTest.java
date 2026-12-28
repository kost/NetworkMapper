package org.kost.nmap.android.networkmapper;

import android.content.Context;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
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

    @Test
    public void nmapXmlOutputParsesRealOpenPortOnLoopback() throws Exception {
        Context ctx = getContext();
        File dataDir = NmapAssetUtil.ensureDataExtracted(ctx, null);
        File xmlOut = new File(ctx.getCacheDir(), "test-scan-" + System.currentTimeMillis() + ".xml");
        try (ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            Thread acceptThread = new Thread(() -> {
                try (Socket client = server.accept()) {
                    // Accept Nmap TCP connect probe and close cleanly.
                } catch (Exception ignored) {
                }
            });
            acceptThread.start();

            runAndCollect(Arrays.asList(
                    ScanTool.NMAP.getBinaryPath(ctx),
                    "--datadir", dataDir.getAbsolutePath(),
                    "-oX", xmlOut.getAbsolutePath(),
                    "-n", "-sT", "-p", String.valueOf(port), "127.0.0.1"
            ));

            NmapXmlParser.ScanReport report = NmapXmlParser.parse(xmlOut);
            assertNotNull("Expected parsed ScanReport from " + xmlOut, report);
            assertEquals(1, report.hostsUp);
            assertEquals(1, report.hosts.size());
            assertEquals("127.0.0.1", report.hosts.get(0).ip);
            assertEquals(1, report.getTotalOpenPorts());
            assertEquals(port, report.hosts.get(0).ports.get(0).portId);
            assertEquals("open", report.hosts.get(0).ports.get(0).state);
        } finally {
            //noinspection ResultOfMethodCallIgnored
            xmlOut.delete();
        }
    }

    @Test
    public void nseScriptCatalogLoadsRealBundledScriptDb() throws Exception {
        Context ctx = getContext();
        File dataDir = NmapAssetUtil.ensureDataExtracted(ctx, null);
        List<NseScriptCatalog.ScriptEntry> scripts = NseScriptCatalog.loadFromDataDir(dataDir);
        assertTrue("Expected >500 NSE scripts, got " + scripts.size(), scripts.size() > 500);

        boolean hasHttpTitle = false;
        boolean hasSslCert = false;
        for (NseScriptCatalog.ScriptEntry entry : scripts) {
            if ("http-title".equals(entry.name)) hasHttpTitle = true;
            if ("ssl-cert".equals(entry.name)) hasSslCert = true;
        }
        assertTrue("Expected http-title in script.db", hasHttpTitle);
        assertTrue("Expected ssl-cert in script.db", hasSslCert);

        List<String> categories = NseScriptCatalog.extractCategories(scripts);
        assertTrue(categories.contains("safe"));
        assertTrue(categories.contains("discovery"));
    }

    @Test
    public void interactiveNcatSendsStdinAndReceivesEcho() throws Exception {
        Context ctx = getContext();
        try (ServerSocket server = new ServerSocket(0, 5, InetAddress.getByName("127.0.0.1"))) {
            int port = server.getLocalPort();
            Thread echoThread = new Thread(() -> {
                try (Socket client = server.accept();
                     BufferedReader in = new BufferedReader(
                             new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8));
                     BufferedWriter out = new BufferedWriter(
                             new OutputStreamWriter(client.getOutputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = in.readLine()) != null) {
                        out.write("ECHO:" + line + "\r\n");
                        out.flush();
                    }
                } catch (Exception ignored) {
                }
            });
            echoThread.start();

            List<String> argv = Arrays.asList(
                    ScanTool.NCAT.getBinaryPath(ctx),
                    "-w", "5",
                    "127.0.0.1", String.valueOf(port)
            );
            ProcessUtil.RunningProcess proc = ProcessUtil.RunningProcess.start(argv, false, true);
            StringBuilder received = new StringBuilder();
            Thread readerThread = new Thread(() -> {
                try (BufferedReader br = new BufferedReader(
                        new InputStreamReader(proc.getProcess().getInputStream(), StandardCharsets.UTF_8))) {
                    String l;
                    while ((l = br.readLine()) != null) {
                        synchronized (received) {
                            received.append(l).append('\n');
                        }
                    }
                } catch (Exception ignored) {
                }
            });
            readerThread.start();

            proc.sendInput("PING_NCAT_123", true);
            long deadline = System.currentTimeMillis() + 5000;
            while (System.currentTimeMillis() < deadline) {
                synchronized (received) {
                    if (received.toString().contains("ECHO:PING_NCAT_123")) {
                        break;
                    }
                }
                Thread.sleep(50);
            }
            proc.closeStdin();
            int exit = proc.getProcess().waitFor();
            readerThread.join(2000);
            assertEquals("Expected clean ncat exit", 0, exit);
            assertTrue("Expected echoed payload, got: " + received,
                    received.toString().contains("ECHO:PING_NCAT_123"));
        }
    }

    @Test
    public void customProfileStoreRoundTripIntegratesWithScanProfile() {
        Context ctx = getContext();
        String name = "TestCustom-" + System.currentTimeMillis();
        CustomProfileStore.CustomProfile saved = CustomProfileStore.upsert(
                ctx, new CustomProfileStore.CustomProfile(null, ScanTool.NMAP, name, "-sV -p 22", false));
        try {
            boolean found = false;
            for (ScanProfile p : ScanProfile.forTool(ctx, ScanTool.NMAP)) {
                if (name.equals(p.getName()) && p.isCustom()) {
                    found = true;
                    assertEquals("-sV -p 22", p.getArgs(false));
                }
            }
            assertTrue("Custom profile not returned by ScanProfile.forTool", found);
        } finally {
            CustomProfileStore.deleteById(ctx, saved.id);
        }
    }

    @Test
    public void nmapAllFormatsOutputGeneratesXmlNormalAndGrepable() throws Exception {
        Context ctx = getContext();
        File dataDir = NmapAssetUtil.ensureDataExtracted(ctx, null);
        String prefix = "test-all-" + System.currentTimeMillis();
        File base = new File(ctx.getCacheDir(), prefix);
        File xmlFile = new File(ctx.getCacheDir(), prefix + ".xml");
        File nmapFile = new File(ctx.getCacheDir(), prefix + ".nmap");
        File gnmapFile = new File(ctx.getCacheDir(), prefix + ".gnmap");
        try {
            runAndCollect(Arrays.asList(
                    ScanTool.NMAP.getBinaryPath(ctx),
                    "--datadir", dataDir.getAbsolutePath(),
                    "-oA", base.getAbsolutePath(),
                    "-n", "-sT", "-p", "1", "127.0.0.1"
            ));
            assertTrue("Missing .xml from -oA", xmlFile.isFile() && xmlFile.length() > 0);
            assertTrue("Missing .nmap from -oA", nmapFile.isFile() && nmapFile.length() > 0);
            assertTrue("Missing .gnmap from -oA", gnmapFile.isFile() && gnmapFile.length() > 0);
            NmapXmlParser.ScanReport parsed = NmapXmlParser.parse(xmlFile);
            assertNotNull("Expected valid XML from -oA", parsed);
            GraphModelBuilder.GraphModel topo = GraphModelBuilder.build(parsed, GraphModelBuilder.Mode.TOPOLOGY);
            assertNotNull("Expected Topology graph model", topo);
            assertFalse(topo.nodes.isEmpty());
        } finally {
            //noinspection ResultOfMethodCallIgnored
            xmlFile.delete();
            //noinspection ResultOfMethodCallIgnored
            nmapFile.delete();
            //noinspection ResultOfMethodCallIgnored
            gnmapFile.delete();
        }

        // Also test ScanHistoryStore.writeAllFormatsZip end-to-end with real -oA output
        File lastBase = ScanHistoryStore.getLastScanBaseFile(ctx);
        runAndCollect(Arrays.asList(
                ScanTool.NMAP.getBinaryPath(ctx),
                "--datadir", dataDir.getAbsolutePath(),
                "-oA", lastBase.getAbsolutePath(),
                "-n", "-sT", "-p", "1", "127.0.0.1"
        ));
        assertTrue(ScanHistoryStore.hasAllFormatsOutput(ctx));
        ByteArrayOutputStream zipBytes = new ByteArrayOutputStream();
        int count = ScanHistoryStore.writeAllFormatsZip(ctx, zipBytes);
        assertEquals(3, count);
        Set<String> names = new HashSet<>();
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes.toByteArray()))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                names.add(entry.getName());
            }
        }
        assertTrue(names.contains("nmap-scan.xml"));
        assertTrue(names.contains("nmap-scan.nmap"));
        assertTrue(names.contains("nmap-scan.gnmap"));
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
