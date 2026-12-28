package org.kost.nmap.android.networkmapper;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

/**
 * Parses Nmap XML (-oX) output into structured host, port, service, OS, and NSE script models.
 */
public final class NmapXmlParser {

    public static final class ScriptResult {
        public final String id;
        public final String output;

        public ScriptResult(String id, String output) {
            this.id = id != null ? id : "";
            this.output = output != null ? output.trim() : "";
        }
    }

    public static final class PortResult {
        public final int portId;
        public final String protocol;
        public final String state;
        public final String serviceName;
        public final String serviceDetail;
        public final List<ScriptResult> scripts;

        public PortResult(int portId, String protocol, String state,
                          String serviceName, String serviceDetail,
                          List<ScriptResult> scripts) {
            this.portId = portId;
            this.protocol = protocol != null ? protocol : "";
            this.state = state != null ? state : "";
            this.serviceName = serviceName != null ? serviceName : "";
            this.serviceDetail = serviceDetail != null ? serviceDetail : "";
            this.scripts = scripts != null ? Collections.unmodifiableList(scripts) : Collections.emptyList();
        }

        public boolean isOpen() {
            return "open".equalsIgnoreCase(state);
        }

        public boolean matchesQuery(String lowerQuery) {
            if (lowerQuery == null || lowerQuery.isEmpty()) {
                return true;
            }
            if ((portId + "/" + protocol).toLowerCase(Locale.US).contains(lowerQuery)) return true;
            if (state.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            if (serviceName.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            if (serviceDetail.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            for (ScriptResult s : scripts) {
                if (s.id.toLowerCase(Locale.US).contains(lowerQuery)
                        || s.output.toLowerCase(Locale.US).contains(lowerQuery)) {
                    return true;
                }
            }
            return false;
        }
    }

    public static final class TraceHop {
        public final int ttl;
        public final String ip;
        public final String host;
        public final Double rttMs;

        public TraceHop(int ttl, String ip, String host, Double rttMs) {
            this.ttl = ttl;
            this.ip = ip != null ? ip : "";
            this.host = host != null ? host : "";
            this.rttMs = rttMs;
        }
    }

    public static final class HostResult {
        public final String ip;
        public final String mac;
        public final String vendor;
        public final List<String> hostnames;
        public final String state;
        public final Double latencyMs;
        public final String osGuess;
        public final String extraPortsSummary;
        public final List<PortResult> ports;
        public final List<ScriptResult> hostScripts;
        public final Integer distance;
        public final List<TraceHop> traceHops;

        public HostResult(String ip, String mac, String vendor, List<String> hostnames,
                          String state, Double latencyMs, String osGuess,
                          String extraPortsSummary, List<PortResult> ports,
                          List<ScriptResult> hostScripts) {
            this(ip, mac, vendor, hostnames, state, latencyMs, osGuess,
                    extraPortsSummary, ports, hostScripts, null, null);
        }

        public HostResult(String ip, String mac, String vendor, List<String> hostnames,
                          String state, Double latencyMs, String osGuess,
                          String extraPortsSummary, List<PortResult> ports,
                          List<ScriptResult> hostScripts, Integer distance,
                          List<TraceHop> traceHops) {
            this.ip = ip != null ? ip : "";
            this.mac = mac != null ? mac : "";
            this.vendor = vendor != null ? vendor : "";
            this.hostnames = hostnames != null ? Collections.unmodifiableList(hostnames) : Collections.emptyList();
            this.state = state != null ? state : "";
            this.latencyMs = latencyMs;
            this.osGuess = osGuess != null ? osGuess : "";
            this.extraPortsSummary = extraPortsSummary != null ? extraPortsSummary : "";
            this.ports = ports != null ? Collections.unmodifiableList(ports) : Collections.emptyList();
            this.hostScripts = hostScripts != null ? Collections.unmodifiableList(hostScripts) : Collections.emptyList();
            this.distance = distance;
            this.traceHops = traceHops != null ? Collections.unmodifiableList(traceHops) : Collections.emptyList();
        }

        public String getDisplayTitle() {
            if (!hostnames.isEmpty()) {
                return hostnames.get(0) + " (" + ip + ")";
            }
            return ip.isEmpty() ? "(unknown host)" : ip;
        }

        public int getOpenPortCount() {
            int count = 0;
            for (PortResult p : ports) {
                if (p.isOpen()) {
                    count++;
                }
            }
            return count;
        }

        public boolean matchesQuery(String lowerQuery) {
            if (lowerQuery == null || lowerQuery.isEmpty()) {
                return true;
            }
            if (ip.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            if (mac.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            if (vendor.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            if (osGuess.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            for (String h : hostnames) {
                if (h.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            }
            for (PortResult p : ports) {
                if (p.matchesQuery(lowerQuery)) return true;
            }
            for (ScriptResult s : hostScripts) {
                if (s.id.toLowerCase(Locale.US).contains(lowerQuery)
                        || s.output.toLowerCase(Locale.US).contains(lowerQuery)) {
                    return true;
                }
            }
            return false;
        }
    }

    public static final class ScanReport {
        public final String nmapVersion;
        public final String args;
        public final String elapsed;
        public final String summary;
        public final int hostsUp;
        public final int hostsDown;
        public final int hostsTotal;
        public final List<HostResult> hosts;

        public ScanReport(String nmapVersion, String args, String elapsed, String summary,
                          int hostsUp, int hostsDown, int hostsTotal, List<HostResult> hosts) {
            this.nmapVersion = nmapVersion != null ? nmapVersion : "";
            this.args = args != null ? args : "";
            this.elapsed = elapsed != null ? elapsed : "";
            this.summary = summary != null ? summary : "";
            this.hostsUp = hostsUp;
            this.hostsDown = hostsDown;
            this.hostsTotal = hostsTotal;
            this.hosts = hosts != null ? Collections.unmodifiableList(hosts) : Collections.emptyList();
        }

        public int getTotalOpenPorts() {
            int total = 0;
            for (HostResult h : hosts) {
                total += h.getOpenPortCount();
            }
            return total;
        }

        public boolean hasTracerouteData() {
            for (HostResult h : hosts) {
                if (!h.traceHops.isEmpty()) {
                    return true;
                }
            }
            return false;
        }
    }

    private NmapXmlParser() {
    }

    public static ScanReport parse(File file) {
        if (file == null || !file.isFile() || file.length() == 0) {
            return null;
        }
        try (FileInputStream in = new FileInputStream(file)) {
            return parse(in);
        } catch (Exception e) {
            return null;
        }
    }

    public static ScanReport parse(InputStream in) {
        if (in == null) {
            return null;
        }
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(false);
            factory.setValidating(false);
            trySetFeature(factory, "http://xml.org/sax/features/external-general-entities", false);
            trySetFeature(factory, "http://xml.org/sax/features/external-parameter-entities", false);
            trySetFeature(factory, "http://apache.org/xml/features/nonvalidating/load-external-dtd", false);

            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setEntityResolver((publicId, systemId) -> new InputSource(new StringReader("")));

            Document doc = builder.parse(in);
            Element root = doc.getDocumentElement();
            if (root == null || !"nmaprun".equals(root.getTagName())) {
                return null;
            }

            String version = root.getAttribute("version");
            String args = root.getAttribute("args");

            List<HostResult> hosts = new ArrayList<>();
            List<Element> hostElements = directChildElements(root, "host");
            for (Element hostEl : hostElements) {
                hosts.add(parseHost(hostEl));
            }

            String elapsed = "";
            String summary = "";
            int hostsUp = 0;
            int hostsDown = 0;
            int hostsTotal = hosts.size();

            Element runstats = firstChildElement(root, "runstats");
            if (runstats != null) {
                Element finished = firstChildElement(runstats, "finished");
                if (finished != null) {
                    elapsed = finished.getAttribute("elapsed");
                    summary = finished.getAttribute("summary");
                }
                Element hostsEl = firstChildElement(runstats, "hosts");
                if (hostsEl != null) {
                    hostsUp = parseIntSafe(hostsEl.getAttribute("up"), hostsUp);
                    hostsDown = parseIntSafe(hostsEl.getAttribute("down"), hostsDown);
                    hostsTotal = parseIntSafe(hostsEl.getAttribute("total"), hostsTotal);
                }
            } else {
                for (HostResult h : hosts) {
                    if ("up".equalsIgnoreCase(h.state)) {
                        hostsUp++;
                    }
                }
            }

            return new ScanReport(version, args, elapsed, summary, hostsUp, hostsDown, hostsTotal, hosts);
        } catch (Exception e) {
            return null;
        }
    }

    private static HostResult parseHost(Element hostEl) {
        String state = "";
        Element statusEl = firstChildElement(hostEl, "status");
        if (statusEl != null) {
            state = statusEl.getAttribute("state");
        }

        String ip = "";
        String mac = "";
        String vendor = "";
        for (Element addrEl : directChildElements(hostEl, "address")) {
            String type = addrEl.getAttribute("addrtype");
            String addr = addrEl.getAttribute("addr");
            if ("ipv4".equals(type) || ("ipv6".equals(type) && ip.isEmpty())) {
                ip = addr;
            } else if ("mac".equals(type)) {
                mac = addr;
                vendor = addrEl.getAttribute("vendor");
            }
        }

        List<String> hostnames = new ArrayList<>();
        Element hostnamesEl = firstChildElement(hostEl, "hostnames");
        if (hostnamesEl != null) {
            for (Element hn : directChildElements(hostnamesEl, "hostname")) {
                String name = hn.getAttribute("name");
                if (!name.isEmpty() && !hostnames.contains(name)) {
                    hostnames.add(name);
                }
            }
        }

        List<PortResult> ports = new ArrayList<>();
        StringBuilder extraPorts = new StringBuilder();
        Element portsEl = firstChildElement(hostEl, "ports");
        if (portsEl != null) {
            for (Element ep : directChildElements(portsEl, "extraports")) {
                String epState = ep.getAttribute("state");
                String epCount = ep.getAttribute("count");
                if (!epCount.isEmpty()) {
                    if (extraPorts.length() > 0) extraPorts.append(", ");
                    extraPorts.append(epCount).append(" ").append(epState);
                }
            }
            for (Element portEl : directChildElements(portsEl, "port")) {
                ports.add(parsePort(portEl));
            }
        }

        String osGuess = "";
        Element osEl = firstChildElement(hostEl, "os");
        if (osEl != null) {
            Element bestMatch = firstChildElement(osEl, "osmatch");
            if (bestMatch != null) {
                String name = bestMatch.getAttribute("name");
                String acc = bestMatch.getAttribute("accuracy");
                osGuess = acc.isEmpty() ? name : name + " (" + acc + "%)";
            }
        }

        List<ScriptResult> hostScripts = new ArrayList<>();
        Element hostscriptEl = firstChildElement(hostEl, "hostscript");
        if (hostscriptEl != null) {
            for (Element sc : directChildElements(hostscriptEl, "script")) {
                hostScripts.add(new ScriptResult(sc.getAttribute("id"), sc.getAttribute("output")));
            }
        }

        Double latencyMs = null;
        Element timesEl = firstChildElement(hostEl, "times");
        if (timesEl != null) {
            String srtt = timesEl.getAttribute("srtt");
            if (!srtt.isEmpty()) {
                try {
                    latencyMs = Long.parseLong(srtt) / 1000.0;
                } catch (NumberFormatException ignored) {
                }
            }
        }

        Integer distance = null;
        Element distanceEl = firstChildElement(hostEl, "distance");
        if (distanceEl != null) {
            String val = distanceEl.getAttribute("value");
            if (!val.isEmpty()) {
                int parsed = parseIntSafe(val, -1);
                if (parsed >= 0) {
                    distance = parsed;
                }
            }
        }

        List<TraceHop> traceHops = new ArrayList<>();
        Element traceEl = firstChildElement(hostEl, "trace");
        if (traceEl != null) {
            for (Element hopEl : directChildElements(traceEl, "hop")) {
                int ttl = parseIntSafe(hopEl.getAttribute("ttl"), 0);
                String hopIp = hopEl.getAttribute("ipaddr");
                String hopHost = hopEl.getAttribute("host");
                Double hopRtt = null;
                String rttStr = hopEl.getAttribute("rtt");
                if (!rttStr.isEmpty()) {
                    try {
                        hopRtt = Double.parseDouble(rttStr);
                    } catch (NumberFormatException ignored) {
                    }
                }
                if (ttl > 0 && !hopIp.isEmpty()) {
                    traceHops.add(new TraceHop(ttl, hopIp, hopHost, hopRtt));
                }
            }
            traceHops.sort((a, b) -> Integer.compare(a.ttl, b.ttl));
        }

        return new HostResult(ip, mac, vendor, hostnames, state, latencyMs,
                osGuess, extraPorts.toString(), ports, hostScripts, distance, traceHops);
    }

    private static PortResult parsePort(Element portEl) {
        int portId = parseIntSafe(portEl.getAttribute("portid"), 0);
        String protocol = portEl.getAttribute("protocol");
        String state = "";
        Element stateEl = firstChildElement(portEl, "state");
        if (stateEl != null) {
            state = stateEl.getAttribute("state");
        }

        String serviceName = "";
        StringBuilder detail = new StringBuilder();
        Element svcEl = firstChildElement(portEl, "service");
        if (svcEl != null) {
            serviceName = svcEl.getAttribute("name");
            appendPart(detail, svcEl.getAttribute("product"));
            appendPart(detail, svcEl.getAttribute("version"));
            String extra = svcEl.getAttribute("extrainfo");
            if (!extra.isEmpty()) {
                appendPart(detail, "(" + extra + ")");
            }
        }

        List<ScriptResult> scripts = new ArrayList<>();
        for (Element sc : directChildElements(portEl, "script")) {
            scripts.add(new ScriptResult(sc.getAttribute("id"), sc.getAttribute("output")));
        }

        return new PortResult(portId, protocol, state, serviceName, detail.toString(), scripts);
    }

    private static void appendPart(StringBuilder sb, String part) {
        if (part != null && !part.isEmpty()) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(part);
        }
    }

    private static Element firstChildElement(Element parent, String tag) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node n = children.item(i);
            if (n.getNodeType() == Node.ELEMENT_NODE && tag.equals(n.getNodeName())) {
                return (Element) n;
            }
        }
        return null;
    }

    private static List<Element> directChildElements(Element parent, String tag) {
        List<Element> list = new ArrayList<>();
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node n = children.item(i);
            if (n.getNodeType() == Node.ELEMENT_NODE && tag.equals(n.getNodeName())) {
                list.add((Element) n);
            }
        }
        return list;
    }

    private static int parseIntSafe(String s, int fallback) {
        if (s == null || s.isEmpty()) return fallback;
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static void trySetFeature(DocumentBuilderFactory factory, String feature, boolean value) {
        try {
            factory.setFeature(feature, value);
        } catch (Exception ignored) {
        }
    }
}
