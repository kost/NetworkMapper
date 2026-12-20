package org.kost.nmap.android.networkmapper;

import org.junit.Test;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class NetUtilTest {

    @Test
    public void hasExplicitDnsOption_matchesExactFlagsOnly() {
        assertTrue(NetUtil.hasExplicitDnsOption(Arrays.asList("-sT", "-n", "192.168.1.1")));
        assertTrue(NetUtil.hasExplicitDnsOption(Collections.singletonList("--system-dns")));
        assertTrue(NetUtil.hasExplicitDnsOption(Arrays.asList("--dns-servers", "1.1.1.1,8.8.8.8")));
        assertTrue(NetUtil.hasExplicitDnsOption(Collections.singletonList("--dns-servers=9.9.9.9")));

        // Must NOT false-match -sn or -Pn
        assertFalse(NetUtil.hasExplicitDnsOption(Arrays.asList("-sn", "-Pn", "-T4", "192.168.1.0/24")));
        assertFalse(NetUtil.hasExplicitDnsOption(Collections.emptyList(), null));
    }

    @Test
    public void hasExplicitXmlOutputOption_detectsOxAndOa() {
        assertTrue(NetUtil.hasExplicitXmlOutputOption(Arrays.asList("-oX", "/tmp/out.xml")));
        assertTrue(NetUtil.hasExplicitXmlOutputOption(Collections.singletonList("-oX-")));
        assertTrue(NetUtil.hasExplicitXmlOutputOption(Arrays.asList("-oA", "scan")));
        assertFalse(NetUtil.hasExplicitXmlOutputOption(Arrays.asList("-oN", "out.txt", "-O")));
    }

    @Test
    public void hasExplicitOutputOption_detectsAllNmapOutputFlags() {
        assertTrue(NetUtil.hasExplicitOutputOption(Arrays.asList("-oX", "a.xml")));
        assertTrue(NetUtil.hasExplicitOutputOption(Arrays.asList("-oA", "base")));
        assertTrue(NetUtil.hasExplicitOutputOption(Arrays.asList("-oN", "a.nmap")));
        assertTrue(NetUtil.hasExplicitOutputOption(Arrays.asList("-oG", "a.gnmap")));
        assertTrue(NetUtil.hasExplicitOutputOption(Collections.singletonList("-oSa.skid")));
        assertFalse(NetUtil.hasExplicitOutputOption(Arrays.asList("-O", "-sV", "-T4", "192.168.1.1")));
    }

    @Test
    public void computeIpv4Cidr_computesNetworkAddress() throws Exception {
        Inet4Address addr1 = (Inet4Address) InetAddress.getByName("192.168.8.42");
        assertEquals("192.168.8.0/24", NetUtil.computeIpv4Cidr(addr1, 24));
        assertEquals("192.168.0.0/16", NetUtil.computeIpv4Cidr(addr1, 16));

        Inet4Address addr2 = (Inet4Address) InetAddress.getByName("10.20.13.99");
        assertEquals("10.20.12.0/22", NetUtil.computeIpv4Cidr(addr2, 22));

        assertNull(NetUtil.computeIpv4Cidr(addr1, 32));
        assertNull(NetUtil.computeIpv4Cidr(addr1, 0));
        assertNull(NetUtil.computeIpv4Cidr(null, 24));
    }
}
