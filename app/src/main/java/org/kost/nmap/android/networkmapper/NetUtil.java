package org.kost.nmap.android.networkmapper;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.os.Build;
import android.text.TextUtils;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Network, DNS, and local subnet discovery utilities.
 */
public class NetUtil {

    public static String getIPs(Context context) {
        StringBuilder sb = new StringBuilder();
        List<String> subnets = detectLocalSubnets(context);
        for (String subnet : subnets) {
            sb.append("[Subnet]: ").append(subnet).append("\n");
        }
        try {
            for (Enumeration<NetworkInterface> en = NetworkInterface.getNetworkInterfaces(); en.hasMoreElements(); ) {
                NetworkInterface intf = en.nextElement();
                for (Enumeration<InetAddress> enumIpAddr = intf.getInetAddresses(); enumIpAddr.hasMoreElements(); ) {
                    InetAddress inetAddress = enumIpAddr.nextElement();
                    if (!inetAddress.isLoopbackAddress()) {
                        sb.append("[IP]: ").append(inetAddress.getHostAddress()).append("\n");
                    }
                }
            }
        } catch (SocketException ignored) {
        }
        return sb.toString();
    }

    /**
     * Detects active local IPv4 CIDR subnets (e.g. 192.168.1.0/24), prioritizing
     * the active network from ConnectivityManager before enumerating interfaces.
     */
    public static List<String> detectLocalSubnets(Context context) {
        Set<String> subnets = new LinkedHashSet<>();

        if (context != null) {
            ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                LinkProperties lp = active != null ? cm.getLinkProperties(active) : null;
                if (lp != null) {
                    for (LinkAddress linkAddr : lp.getLinkAddresses()) {
                        addIpv4Subnet(subnets, linkAddr.getAddress(), linkAddr.getPrefixLength());
                    }
                }
            }
        }

        try {
            for (Enumeration<NetworkInterface> en = NetworkInterface.getNetworkInterfaces(); en.hasMoreElements(); ) {
                NetworkInterface intf = en.nextElement();
                if (!intf.isUp() || intf.isLoopback()) {
                    continue;
                }
                for (InterfaceAddress ifAddr : intf.getInterfaceAddresses()) {
                    addIpv4Subnet(subnets, ifAddr.getAddress(), ifAddr.getNetworkPrefixLength());
                }
            }
        } catch (SocketException ignored) {
        }

        return new ArrayList<>(subnets);
    }

    static String computeIpv4Cidr(Inet4Address addr, int prefixLength) {
        if (addr == null || prefixLength < 8 || prefixLength > 30) {
            return null;
        }
        byte[] bytes = addr.getAddress();
        int ip = ((bytes[0] & 0xFF) << 24)
                | ((bytes[1] & 0xFF) << 16)
                | ((bytes[2] & 0xFF) << 8)
                | (bytes[3] & 0xFF);
        int mask = 0xFFFFFFFF << (32 - prefixLength);
        int net = ip & mask;
        return ((net >>> 24) & 0xFF) + "."
                + ((net >>> 16) & 0xFF) + "."
                + ((net >>> 8) & 0xFF) + "."
                + (net & 0xFF) + "/" + prefixLength;
    }

    private static void addIpv4Subnet(Set<String> out, InetAddress addr, int prefixLength) {
        if (!(addr instanceof Inet4Address) || addr.isLoopbackAddress() || addr.isLinkLocalAddress()) {
            return;
        }
        String cidr = computeIpv4Cidr((Inet4Address) addr, prefixLength);
        if (cidr != null) {
            out.add(cidr);
        }
    }

    @SafeVarargs
    public static boolean hasExplicitDnsOption(List<String>... argLists) {
        for (List<String> args : argLists) {
            if (args == null) {
                continue;
            }
            for (String arg : args) {
                if ("-n".equals(arg)
                        || "--system-dns".equals(arg)
                        || "--dns-servers".equals(arg)
                        || arg.startsWith("--dns-servers=")) {
                    return true;
                }
            }
        }
        return false;
    }

    @SafeVarargs
    public static boolean hasExplicitXmlOutputOption(List<String>... argLists) {
        for (List<String> args : argLists) {
            if (args == null) {
                continue;
            }
            for (String arg : args) {
                if ("-oX".equals(arg) || "-oA".equals(arg)
                        || arg.startsWith("-oX") || arg.startsWith("-oA")) {
                    return true;
                }
            }
        }
        return false;
    }

    @SafeVarargs
    public static boolean hasExplicitOutputOption(List<String>... argLists) {
        for (List<String> args : argLists) {
            if (args == null) {
                continue;
            }
            for (String arg : args) {
                if (arg.startsWith("-oX")
                        || arg.startsWith("-oA")
                        || arg.startsWith("-oN")
                        || arg.startsWith("-oG")
                        || arg.startsWith("-oS")) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Builds DNS argv tokens for Nmap on Android (which has no /etc/resolv.conf).
     * Uses active network DNS servers via --dns-servers for fast parallel mass_dns,
     * falling back to --system-dns when Private DNS (DoT) is active or no servers are available.
     */
    public static List<String> buildDnsArgs(Context context) {
        ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return Collections.singletonList("--system-dns");
        }
        Network activeNetwork = cm.getActiveNetwork();
        if (activeNetwork == null) {
            return Collections.singletonList("--system-dns");
        }
        LinkProperties linkProperties = cm.getLinkProperties(activeNetwork);
        if (linkProperties == null) {
            return Collections.singletonList("--system-dns");
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && linkProperties.isPrivateDnsActive()) {
            return Collections.singletonList("--system-dns");
        }

        List<InetAddress> dnsServers = linkProperties.getDnsServers();
        Set<String> validServers = new LinkedHashSet<>();
        for (InetAddress addr : dnsServers) {
            if (addr == null || addr.isLinkLocalAddress() || addr.isAnyLocalAddress()) {
                continue;
            }
            String host = addr.getHostAddress();
            if (host == null || host.isEmpty()) {
                continue;
            }
            int pct = host.indexOf('%');
            if (pct >= 0) {
                host = host.substring(0, pct);
            }
            if (!host.isEmpty()) {
                validServers.add(host);
            }
        }

        if (validServers.isEmpty()) {
            return Collections.singletonList("--system-dns");
        }
        return Arrays.asList("--dns-servers", TextUtils.join(",", validServers));
    }
}
