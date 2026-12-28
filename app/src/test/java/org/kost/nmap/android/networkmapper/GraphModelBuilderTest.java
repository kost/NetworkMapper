package org.kost.nmap.android.networkmapper;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class GraphModelBuilderTest {

    private static final String TRACEROUTE_XML =
            "<?xml version=\"1.0\"?>\n"
            + "<nmaprun version=\"7.993\">\n"
            + "  <host>\n"
            + "    <status state=\"up\"/>\n"
            + "    <address addr=\"93.184.216.34\" addrtype=\"ipv4\"/>\n"
            + "    <hostnames><hostname name=\"example.com\"/></hostnames>\n"
            + "    <ports>\n"
            + "      <port protocol=\"tcp\" portid=\"80\"><state state=\"open\"/><service name=\"http\"/></port>\n"
            + "      <port protocol=\"tcp\" portid=\"443\"><state state=\"open\"/><service name=\"https\"/></port>\n"
            + "    </ports>\n"
            + "    <distance value=\"4\"/>\n"
            + "    <trace>\n"
            + "      <hop ttl=\"1\" ipaddr=\"192.168.1.1\" rtt=\"1.20\" host=\"gw.lan\"/>\n"
            + "      <hop ttl=\"3\" ipaddr=\"10.0.0.1\" rtt=\"8.50\"/>\n"
            + "      <hop ttl=\"4\" ipaddr=\"93.184.216.34\" rtt=\"14.10\" host=\"example.com\"/>\n"
            + "    </trace>\n"
            + "  </host>\n"
            + "</nmaprun>\n";

    private static final String MULTI_SUBNET_XML =
            "<?xml version=\"1.0\"?>\n"
            + "<nmaprun version=\"7.993\">\n"
            + "  <host>\n"
            + "    <status state=\"up\"/>\n"
            + "    <address addr=\"192.168.1.10\" addrtype=\"ipv4\"/>\n"
            + "    <ports>\n"
            + "      <port protocol=\"tcp\" portid=\"22\"><state state=\"open\"/><service name=\"ssh\"/></port>\n"
            + "      <port protocol=\"tcp\" portid=\"80\"><state state=\"open\"/><service name=\"http\"/></port>\n"
            + "    </ports>\n"
            + "  </host>\n"
            + "  <host>\n"
            + "    <status state=\"up\"/>\n"
            + "    <address addr=\"192.168.2.20\" addrtype=\"ipv4\"/>\n"
            + "    <ports>\n"
            + "      <port protocol=\"tcp\" portid=\"22\"><state state=\"open\"/><service name=\"ssh\"/></port>\n"
            + "      <port protocol=\"tcp\" portid=\"445\"><state state=\"open\"/><service name=\"microsoft-ds\"/></port>\n"
            + "    </ports>\n"
            + "  </host>\n"
            + "</nmaprun>\n";

    @Test
    public void buildTopology_usesRealTracerouteHopsAndGhostGap() {
        NmapXmlParser.ScanReport report = NmapXmlParser.parse(
                new ByteArrayInputStream(TRACEROUTE_XML.getBytes(StandardCharsets.UTF_8)));
        assertNotNull(report);
        assertTrue(report.hasTracerouteData());
        assertEquals(Integer.valueOf(4), report.hosts.get(0).distance);
        assertEquals(3, report.hosts.get(0).traceHops.size());

        GraphModelBuilder.GraphModel model =
                GraphModelBuilder.build(report, GraphModelBuilder.Mode.TOPOLOGY);
        assertNotNull(model);
        assertTrue(model.drawConcentricRings);
        assertTrue(model.nodeById.containsKey("local"));
        assertTrue(model.nodeById.containsKey("router:192.168.1.1"));
        assertTrue(model.nodeById.containsKey("router:10.0.0.1"));
        assertTrue(model.nodeById.containsKey("host:93.184.216.34"));

        // TTL gap (1 -> 3) should produce a ghost hop
        boolean foundGhost = false;
        for (GraphModelBuilder.GraphNode n : model.nodes) {
            if (n.type == GraphModelBuilder.NodeType.GHOST) {
                foundGhost = true;
            }
        }
        assertTrue("Expected ghost hop for skipped TTL 2", foundGhost);

        // Selecting leaf host highlights entire chain back to local
        Set<String> path = model.computeHighlightedNodeIds("host:93.184.216.34");
        assertTrue(path.contains("local"));
        assertTrue(path.contains("router:192.168.1.1"));
        assertTrue(path.contains("router:10.0.0.1"));
        assertTrue(path.contains("host:93.184.216.34"));
    }

    @Test
    public void buildTopology_singleHostWithoutTraceRadiatesOpenPorts() {
        String xml = "<?xml version=\"1.0\"?><nmaprun><host><status state=\"up\"/>"
                + "<address addr=\"192.168.8.20\" addrtype=\"ipv4\"/>"
                + "<ports>"
                + "<port protocol=\"tcp\" portid=\"22\"><state state=\"open\"/><service name=\"ssh\"/></port>"
                + "<port protocol=\"tcp\" portid=\"443\"><state state=\"open\"/><service name=\"https\"/></port>"
                + "</ports></host></nmaprun>";
        NmapXmlParser.ScanReport report = NmapXmlParser.parse(
                new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        GraphModelBuilder.GraphModel model =
                GraphModelBuilder.build(report, GraphModelBuilder.Mode.TOPOLOGY);
        assertNotNull(model);
        assertEquals(4, model.nodes.size()); // host + local + 22/tcp + 443/tcp
        assertTrue(model.nodeById.containsKey("svc:22/tcp"));
        assertTrue(model.nodeById.containsKey("svc:443/tcp"));
        assertTrue(model.nodeById.get("svc:22/tcp").matchesQuery("ssh"));
    }

    @Test
    public void buildTopology_multiSubnetCreatesSubnetClusterNodes() {
        NmapXmlParser.ScanReport report = NmapXmlParser.parse(
                new ByteArrayInputStream(MULTI_SUBNET_XML.getBytes(StandardCharsets.UTF_8)));
        GraphModelBuilder.GraphModel model =
                GraphModelBuilder.build(report, GraphModelBuilder.Mode.TOPOLOGY);
        assertNotNull(model);
        assertTrue(model.nodeById.containsKey("subnet:192.168.1.0/24"));
        assertTrue(model.nodeById.containsKey("subnet:192.168.2.0/24"));
        assertTrue(model.nodeById.containsKey("host:192.168.1.10"));
        assertTrue(model.nodeById.containsKey("host:192.168.2.20"));
    }

    @Test
    public void buildServices_createsBipartiteHostServiceExposureGraph() {
        NmapXmlParser.ScanReport report = NmapXmlParser.parse(
                new ByteArrayInputStream(MULTI_SUBNET_XML.getBytes(StandardCharsets.UTF_8)));
        GraphModelBuilder.GraphModel model =
                GraphModelBuilder.build(report, GraphModelBuilder.Mode.SERVICES);
        assertNotNull(model);
        assertFalse(model.drawConcentricRings);
        assertTrue(model.nodeById.containsKey("svc:22/tcp"));
        assertEquals("2", model.nodeById.get("svc:22/tcp").badge);
        assertEquals(2, model.nodeById.get("svc:22/tcp").relatedHosts.size());

        // Highlighting 22/tcp connects to both hosts
        Set<String> sshConnected = model.computeHighlightedNodeIds("svc:22/tcp");
        assertTrue(sshConnected.contains("host:192.168.1.10"));
        assertTrue(sshConnected.contains("host:192.168.2.20"));
        assertFalse(sshConnected.contains("svc:445/tcp"));
    }
}
