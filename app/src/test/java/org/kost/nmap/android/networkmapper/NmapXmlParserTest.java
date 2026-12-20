package org.kost.nmap.android.networkmapper;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class NmapXmlParserTest {

    private static final String SAMPLE_XML =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            + "<!DOCTYPE nmaprun>\n"
            + "<nmaprun scanner=\"nmap\" args=\"nmap -sV 192.168.8.20\" startstr=\"Sun Dec 20 07:00:00 2026\">\n"
            + "  <host>\n"
            + "    <status state=\"up\" reason=\"syn-ack\"/>\n"
            + "    <address addr=\"192.168.8.20\" addrtype=\"ipv4\"/>\n"
            + "    <address addr=\"AA:BB:CC:DD:EE:FF\" addrtype=\"mac\" vendor=\"Acme Corp\"/>\n"
            + "    <hostnames><hostname name=\"frame.lan\" type=\"PTR\"/></hostnames>\n"
            + "    <ports>\n"
            + "      <extraports state=\"closed\" count=\"997\"/>\n"
            + "      <port protocol=\"tcp\" portid=\"22\">\n"
            + "        <state state=\"open\" reason=\"syn-ack\"/>\n"
            + "        <service name=\"ssh\" product=\"OpenSSH\" version=\"9.6p1\" extrainfo=\"Ubuntu Linux\"/>\n"
            + "        <script id=\"ssh-hostkey\" output=\"256 aa:bb:cc (ED25519)\"/>\n"
            + "      </port>\n"
            + "      <port protocol=\"tcp\" portid=\"80\">\n"
            + "        <state state=\"open\" reason=\"syn-ack\"/>\n"
            + "        <service name=\"http\" product=\"nginx\" version=\"1.24.0\"/>\n"
            + "      </port>\n"
            + "      <port protocol=\"tcp\" portid=\"443\">\n"
            + "        <state state=\"filtered\" reason=\"no-response\"/>\n"
            + "        <service name=\"https\"/>\n"
            + "      </port>\n"
            + "    </ports>\n"
            + "    <os><osmatch name=\"Linux 5.15\" accuracy=\"98\"/></os>\n"
            + "    <hostscript><script id=\"clock-skew\" output=\"0s\"/></hostscript>\n"
            + "    <times srtt=\"2100\" rttvar=\"500\" to=\"100000\"/>\n"
            + "  </host>\n"
            + "  <host>\n"
            + "    <status state=\"down\" reason=\"no-response\"/>\n"
            + "    <address addr=\"192.168.8.21\" addrtype=\"ipv4\"/>\n"
            + "  </host>\n"
            + "  <runstats>\n"
            + "    <finished elapsed=\"1.45\" summary=\"Nmap done: 2 IP addresses (1 host up) scanned in 1.45 seconds\"/>\n"
            + "    <hosts up=\"1\" down=\"1\" total=\"2\"/>\n"
            + "  </runstats>\n"
            + "</nmaprun>\n";

    @Test
    public void parse_extractsHostsPortsServicesOsScriptsAndStats() {
        NmapXmlParser.ScanReport report = NmapXmlParser.parse(
                new ByteArrayInputStream(SAMPLE_XML.getBytes(StandardCharsets.UTF_8)));
        assertNotNull(report);
        assertEquals(1, report.hostsUp);
        assertEquals(2, report.hostsTotal);
        assertEquals("1.45", report.elapsed);
        assertEquals(2, report.getTotalOpenPorts());
        assertEquals(2, report.hosts.size());

        NmapXmlParser.HostResult host = report.hosts.get(0);
        assertEquals("192.168.8.20", host.ip);
        assertEquals(1, host.hostnames.size());
        assertEquals("frame.lan", host.hostnames.get(0));
        assertEquals("frame.lan (192.168.8.20)", host.getDisplayTitle());
        assertEquals("AA:BB:CC:DD:EE:FF", host.mac);
        assertEquals("Acme Corp", host.vendor);
        assertEquals("Linux 5.15 (98%)", host.osGuess);
        assertEquals("997 closed", host.extraPortsSummary);
        assertNotNull(host.latencyMs);
        assertEquals(2.1, host.latencyMs, 0.01);
        assertEquals(2, host.getOpenPortCount());
        assertEquals(3, host.ports.size());

        NmapXmlParser.PortResult ssh = host.ports.get(0);
        assertEquals(22, ssh.portId);
        assertEquals("tcp", ssh.protocol);
        assertEquals("open", ssh.state);
        assertEquals("ssh", ssh.serviceName);
        assertTrue(ssh.serviceDetail.contains("OpenSSH"));
        assertTrue(ssh.serviceDetail.contains("9.6p1"));
        assertEquals(1, ssh.scripts.size());
        assertEquals("ssh-hostkey", ssh.scripts.get(0).id);

        assertEquals(1, host.hostScripts.size());
        assertEquals("clock-skew", host.hostScripts.get(0).id);

        assertTrue(host.matchesQuery("openssh"));
        assertTrue(host.matchesQuery("frame.lan"));
        assertTrue(host.matchesQuery("443"));
        assertTrue(host.matchesQuery("ssh-hostkey"));
        assertFalse(host.matchesQuery("nonexistent-service"));
    }

    @Test
    public void parse_returnsNullForInvalidOrEmptyXml() {
        assertNull(NmapXmlParser.parse(new ByteArrayInputStream(new byte[0])));
        assertNull(NmapXmlParser.parse(new ByteArrayInputStream("<not-xml".getBytes(StandardCharsets.UTF_8))));
    }
}
