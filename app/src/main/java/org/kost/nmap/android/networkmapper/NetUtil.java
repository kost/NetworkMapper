package org.kost.nmap.android.networkmapper;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.os.Build;
import android.text.TextUtils;

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Net Utility Class
 */
public class NetUtil {

    static public String getIPs() {
        StringBuilder interfaces = new StringBuilder();
        try {
            for (Enumeration<NetworkInterface> en = NetworkInterface.getNetworkInterfaces(); en.hasMoreElements(); ) {
                NetworkInterface intf = en.nextElement();
                for (Enumeration<InetAddress> enumIpAddr = intf.getInetAddresses(); enumIpAddr.hasMoreElements(); ) {
                    InetAddress inetAddress = enumIpAddr.nextElement();
                    if (!inetAddress.isLoopbackAddress()) {
                        interfaces.append("[IP]: ").append(inetAddress.getHostAddress()).append("\n");
                    }
                }
            }
        } catch (SocketException ignored) {
        }
        return interfaces.toString();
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
