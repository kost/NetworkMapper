package org.kost.nmap.android.networkmapper;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure-Java graph layout engine converting {@link NmapXmlParser.ScanReport} into
 * positioned nodes and edges for both Zenmap-style radial Topology and Services Exposure views.
 */
public final class GraphModelBuilder {

    public enum Mode {
        TOPOLOGY,
        SERVICES
    }

    public enum NodeType {
        LOCAL,
        ROUTER,
        SUBNET,
        HOST,
        SERVICE,
        GHOST
    }

    public enum ExposureLevel {
        NEUTRAL,
        LOW,
        MEDIUM,
        HIGH
    }

    public static final class GraphNode {
        public final String id;
        public final NodeType type;
        public final String label;
        public final String sublabel;
        public final String badge;
        public final ExposureLevel exposure;
        public final NmapXmlParser.HostResult hostRef;
        public final NmapXmlParser.PortResult portRef;
        public final List<NmapXmlParser.HostResult> relatedHosts;
        public float x;
        public float y;
        public float radius;
        public int ring;

        public GraphNode(String id, NodeType type, String label, String sublabel, String badge,
                         ExposureLevel exposure, float radius, int ring,
                         NmapXmlParser.HostResult hostRef, NmapXmlParser.PortResult portRef,
                         List<NmapXmlParser.HostResult> relatedHosts) {
            this.id = id;
            this.type = type;
            this.label = label != null ? label : "";
            this.sublabel = sublabel != null ? sublabel : "";
            this.badge = badge != null ? badge : "";
            this.exposure = exposure != null ? exposure : ExposureLevel.NEUTRAL;
            this.radius = radius;
            this.ring = ring;
            this.hostRef = hostRef;
            this.portRef = portRef;
            this.relatedHosts = relatedHosts != null
                    ? Collections.unmodifiableList(relatedHosts)
                    : Collections.emptyList();
        }

        public boolean matchesQuery(String lowerQuery) {
            if (lowerQuery == null || lowerQuery.isEmpty()) {
                return true;
            }
            if (label.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            if (sublabel.toLowerCase(Locale.US).contains(lowerQuery)) return true;
            if (hostRef != null && hostRef.matchesQuery(lowerQuery)) return true;
            if (portRef != null && portRef.matchesQuery(lowerQuery)) return true;
            return false;
        }
    }

    public static final class GraphEdge {
        public final String fromId;
        public final String toId;
        public final String label;
        public final boolean dashed;
        public final boolean curved;

        public GraphEdge(String fromId, String toId, String label, boolean dashed, boolean curved) {
            this.fromId = fromId;
            this.toId = toId;
            this.label = label != null ? label : "";
            this.dashed = dashed;
            this.curved = curved;
        }
    }

    public static final class GraphModel {
        public final Mode mode;
        public final String subtitle;
        public final boolean drawConcentricRings;
        public final List<Float> ringRadii;
        public final List<GraphNode> nodes;
        public final List<GraphEdge> edges;
        public final Map<String, GraphNode> nodeById;
        public final Map<String, String> parentById;
        public final float minX;
        public final float maxX;
        public final float minY;
        public final float maxY;

        public GraphModel(Mode mode, String subtitle, boolean drawConcentricRings,
                          List<Float> ringRadii, List<GraphNode> nodes, List<GraphEdge> edges,
                          Map<String, String> parentById) {
            this.mode = mode;
            this.subtitle = subtitle != null ? subtitle : "";
            this.drawConcentricRings = drawConcentricRings;
            this.ringRadii = ringRadii != null ? Collections.unmodifiableList(ringRadii) : Collections.emptyList();
            this.nodes = Collections.unmodifiableList(nodes);
            this.edges = Collections.unmodifiableList(edges);
            this.parentById = parentById != null ? Collections.unmodifiableMap(parentById) : Collections.emptyMap();

            Map<String, GraphNode> map = new LinkedHashMap<>();
            float mnX = Float.POSITIVE_INFINITY;
            float mxX = Float.NEGATIVE_INFINITY;
            float mnY = Float.POSITIVE_INFINITY;
            float mxY = Float.NEGATIVE_INFINITY;
            for (GraphNode n : nodes) {
                map.put(n.id, n);
                float padLeft = (mode == Mode.SERVICES && n.type == NodeType.HOST)
                        ? n.radius + 170f
                        : n.radius + 88f;
                float padRight = (mode == Mode.SERVICES && n.type == NodeType.SERVICE)
                        ? n.radius + 145f
                        : n.radius + 88f;
                float padY = n.radius + 54f;
                if (n.x - padLeft < mnX) mnX = n.x - padLeft;
                if (n.x + padRight > mxX) mxX = n.x + padRight;
                if (n.y - padY < mnY) mnY = n.y - padY;
                if (n.y + padY > mxY) mxY = n.y + padY;
            }
            if (nodes.isEmpty()) {
                mnX = -100f;
                mxX = 100f;
                mnY = -100f;
                mxY = 100f;
            }
            this.nodeById = Collections.unmodifiableMap(map);
            this.minX = mnX;
            this.maxX = mxX;
            this.minY = mnY;
            this.maxY = mxY;
        }

        /**
         * Returns the set of node IDs connected to {@code selectedId} (direct neighbors + path to root).
         */
        public Set<String> computeHighlightedNodeIds(String selectedId) {
            Set<String> result = new HashSet<>();
            if (selectedId == null || !nodeById.containsKey(selectedId)) {
                return result;
            }
            result.add(selectedId);
            // Walk ancestors back to root in Topology tree
            String cur = selectedId;
            int guard = 0;
            while (cur != null && guard++ < 64) {
                String parent = parentById.get(cur);
                if (parent != null) {
                    result.add(parent);
                }
                cur = parent;
            }
            // Add direct neighbors (children in Topology, linked hosts/services in Services)
            for (GraphEdge e : edges) {
                if (selectedId.equals(e.fromId)) {
                    result.add(e.toId);
                } else if (selectedId.equals(e.toId)) {
                    result.add(e.fromId);
                }
            }
            return result;
        }

        public boolean isEdgeHighlighted(GraphEdge edge, Set<String> highlightedNodes, String selectedId) {
            if (selectedId == null || highlightedNodes.isEmpty()) {
                return false;
            }
            if (selectedId.equals(edge.fromId) || selectedId.equals(edge.toId)) {
                return true;
            }
            // Ancestor chain edge in Topology
            return highlightedNodes.contains(edge.fromId)
                    && highlightedNodes.contains(edge.toId)
                    && edge.fromId.equals(parentById.get(edge.toId));
        }
    }

    private static final float BASE_RING_STEP = 195f;
    private static final int MAX_SERVICE_SATELLITES = 24;

    private GraphModelBuilder() {
    }

    public static GraphModel build(NmapXmlParser.ScanReport report, Mode mode) {
        if (report == null || report.hosts.isEmpty()) {
            return null;
        }
        List<NmapXmlParser.HostResult> activeHosts = selectActiveHosts(report.hosts);
        if (activeHosts.isEmpty()) {
            return null;
        }
        if (mode == Mode.SERVICES) {
            return buildServicesModel(activeHosts);
        }
        return buildTopologyModel(report, activeHosts);
    }

    private static List<NmapXmlParser.HostResult> selectActiveHosts(List<NmapXmlParser.HostResult> hosts) {
        List<NmapXmlParser.HostResult> up = new ArrayList<>();
        for (NmapXmlParser.HostResult h : hosts) {
            if ("up".equalsIgnoreCase(h.state)) {
                up.add(h);
            }
        }
        return up.isEmpty() ? hosts : up;
    }

    private static GraphModel buildTopologyModel(NmapXmlParser.ScanReport report,
                                                 List<NmapXmlParser.HostResult> hosts) {
        if (report.hasTracerouteData()) {
            return buildTracerouteTopology(hosts);
        }
        if (hosts.size() == 1) {
            return buildSingleHostTopology(hosts.get(0));
        }
        return buildMultiHostTopology(hosts);
    }

    /**
     * Zenmap-style radial tree using real Nmap {@code <trace><hop>} paths.
     */
    private static GraphModel buildTracerouteTopology(List<NmapXmlParser.HostResult> hosts) {
        Map<String, NmapXmlParser.HostResult> hostByIp = new LinkedHashMap<>();
        for (NmapXmlParser.HostResult h : hosts) {
            if (!h.ip.isEmpty()) {
                hostByIp.put(h.ip, h);
            }
        }

        Map<String, GraphNode> nodeMap = new LinkedHashMap<>();
        Map<String, List<String>> childrenMap = new LinkedHashMap<>();
        Map<String, String> parentMap = new HashMap<>();
        List<GraphEdge> edges = new ArrayList<>();
        Set<String> edgeKeys = new HashSet<>();

        GraphNode local = new GraphNode(
                "local", NodeType.LOCAL, "This Device", "", "You",
                ExposureLevel.NEUTRAL, 26f, 0, null, null, null);
        nodeMap.put(local.id, local);
        childrenMap.put(local.id, new ArrayList<>());

        int maxDepth = 1;
        for (NmapXmlParser.HostResult host : hosts) {
            String hostId = "host:" + host.ip;
            if (!nodeMap.containsKey(hostId)) {
                nodeMap.put(hostId, makeHostNode(host, 1));
                childrenMap.put(hostId, new ArrayList<>());
            }

            if (host.traceHops.isEmpty()) {
                attachTreeEdge(local.id, hostId, formatLatency(host.latencyMs), false,
                        childrenMap, parentMap, edges, edgeKeys);
                continue;
            }

            String prevId = local.id;
            int prevTtl = 0;
            boolean attachedHost = false;
            for (NmapXmlParser.TraceHop hop : host.traceHops) {
                if (hop.ttl > prevTtl + 1) {
                    int skipped = hop.ttl - prevTtl - 1;
                    String ghostId = "ghost:" + prevId + ":" + hop.ttl;
                    if (!nodeMap.containsKey(ghostId)) {
                        String gLabel = skipped == 1 ? "*" : "* (x" + skipped + ")";
                        nodeMap.put(ghostId, new GraphNode(
                                ghostId, NodeType.GHOST, gLabel, "No reply", "*",
                                ExposureLevel.NEUTRAL, 14f, 0, null, null, null));
                        childrenMap.put(ghostId, new ArrayList<>());
                    }
                    attachTreeEdge(prevId, ghostId, "", true, childrenMap, parentMap, edges, edgeKeys);
                    prevId = ghostId;
                }

                String nextId;
                if (hop.ip.equals(host.ip)) {
                    nextId = hostId;
                    attachedHost = true;
                } else if (hostByIp.containsKey(hop.ip)) {
                    nextId = "host:" + hop.ip;
                    if (!nodeMap.containsKey(nextId)) {
                        nodeMap.put(nextId, makeHostNode(hostByIp.get(hop.ip), 0));
                        childrenMap.put(nextId, new ArrayList<>());
                    }
                } else {
                    nextId = "router:" + hop.ip;
                    if (!nodeMap.containsKey(nextId)) {
                        String rLabel = !hop.host.isEmpty() ? shortLabel(hop.host) : hop.ip;
                        String rSub = !hop.host.isEmpty() ? hop.ip : "Hop " + hop.ttl;
                        nodeMap.put(nextId, new GraphNode(
                                nextId, NodeType.ROUTER, rLabel, rSub, "R",
                                ExposureLevel.NEUTRAL, 18f, 0, null, null, null));
                        childrenMap.put(nextId, new ArrayList<>());
                    }
                }

                if (!nextId.equals(prevId) && !isAncestor(nextId, prevId, parentMap)) {
                    attachTreeEdge(prevId, nextId, formatLatency(hop.rttMs), false,
                            childrenMap, parentMap, edges, edgeKeys);
                    prevId = nextId;
                }
                prevTtl = hop.ttl;
                if (attachedHost) {
                    break;
                }
            }

            if (!attachedHost && !hostId.equals(prevId) && !isAncestor(hostId, prevId, parentMap)) {
                attachTreeEdge(prevId, hostId, formatLatency(host.latencyMs), false,
                        childrenMap, parentMap, edges, edgeKeys);
            }
        }

        // Assign rings by BFS depth from local
        Map<Integer, Integer> ringCounts = new HashMap<>();
        assignTreeDepths(local.id, 0, nodeMap, childrenMap, ringCounts);
        for (int d : ringCounts.keySet()) {
            if (d > maxDepth) maxDepth = d;
        }

        List<Float> ringRadii = computeRingRadii(maxDepth, ringCounts);
        Map<String, Integer> weights = new HashMap<>();
        computeLeafWeights(local.id, childrenMap, weights);
        layoutRadialSubtree(local.id, -Math.PI / 2.0, -Math.PI / 2.0 + 2.0 * Math.PI,
                nodeMap, childrenMap, weights, ringRadii);

        String subtitle = String.format(Locale.US, "Traceroute topology • %d hosts • %d hops",
                hosts.size(), maxDepth);
        return new GraphModel(Mode.TOPOLOGY, subtitle, true, ringRadii,
                new ArrayList<>(nodeMap.values()), edges, parentMap);
    }

    /**
     * Rich single-host topology: places the scanned host at center, This Device at 12 o'clock,
     * and radiates open ports/services around the host.
     */
    private static GraphModel buildSingleHostTopology(NmapXmlParser.HostResult host) {
        List<GraphNode> nodes = new ArrayList<>();
        List<GraphEdge> edges = new ArrayList<>();
        Map<String, String> parentMap = new HashMap<>();

        List<NmapXmlParser.PortResult> openPorts = new ArrayList<>();
        for (NmapXmlParser.PortResult p : host.ports) {
            if (p.isOpen()) {
                openPorts.add(p);
            }
        }

        String hostId = "host:" + host.ip;
        GraphNode hostNode = makeHostNode(host, 0);
        hostNode.x = 0f;
        hostNode.y = 0f;
        nodes.add(hostNode);

        GraphNode local = new GraphNode(
                "local", NodeType.LOCAL, "This Device", "", "You",
                ExposureLevel.NEUTRAL, 24f, 1, null, null, null);
        nodes.add(local);

        int shownPorts = Math.min(openPorts.size(), MAX_SERVICE_SATELLITES);
        boolean hasOverflow = openPorts.size() > shownPorts;
        int totalSatellites = 1 + shownPorts + (hasOverflow ? 1 : 0);

        float ringRadius = Math.max(BASE_RING_STEP, (totalSatellites * 138f) / (float) (2.0 * Math.PI));
        if (totalSatellites == 1) {
            ringRadius = 165f;
        }

        // Place This Device at top (-PI/2)
        double startAngle = -Math.PI / 2.0;
        local.x = (float) (Math.cos(startAngle) * ringRadius);
        local.y = (float) (Math.sin(startAngle) * ringRadius);
        edges.add(new GraphEdge(local.id, hostId, formatLatency(host.latencyMs), false, false));
        parentMap.put(hostId, local.id);

        double step = (2.0 * Math.PI) / totalSatellites;
        for (int i = 0; i < shownPorts; i++) {
            NmapXmlParser.PortResult p = openPorts.get(i);
            double angle = startAngle + step * (i + 1);
            String svcId = "svc:" + p.portId + "/" + p.protocol;
            String svcLabel = p.portId + "/" + p.protocol;
            String svcSub = p.serviceName.isEmpty() ? p.serviceDetail : p.serviceName;
            GraphNode svcNode = new GraphNode(
                    svcId, NodeType.SERVICE, svcLabel, shortLabel(svcSub), String.valueOf(p.portId),
                    ExposureLevel.NEUTRAL, 20f, 1, null, p, Collections.singletonList(host));
            svcNode.x = (float) (Math.cos(angle) * ringRadius);
            svcNode.y = (float) (Math.sin(angle) * ringRadius);
            nodes.add(svcNode);
            edges.add(new GraphEdge(hostId, svcId, "", false, false));
            parentMap.put(svcId, hostId);
        }

        if (hasOverflow) {
            int extra = openPorts.size() - shownPorts;
            double angle = startAngle + step * (shownPorts + 1);
            String moreId = "svc:more";
            GraphNode moreNode = new GraphNode(
                    moreId, NodeType.GHOST, "+" + extra + " more", "open ports", "+" + extra,
                    ExposureLevel.NEUTRAL, 18f, 1, null, null, Collections.singletonList(host));
            moreNode.x = (float) (Math.cos(angle) * ringRadius);
            moreNode.y = (float) (Math.sin(angle) * ringRadius);
            nodes.add(moreNode);
            edges.add(new GraphEdge(hostId, moreId, "", true, false));
            parentMap.put(moreId, hostId);
        }

        String subtitle = String.format(Locale.US, "Host port map • %d open ports", openPorts.size());
        return new GraphModel(Mode.TOPOLOGY, subtitle, true,
                Collections.singletonList(ringRadius), nodes, edges, parentMap);
    }

    /**
     * Multi-host topology without traceroute: clusters by /24 subnet when multiple subnets
     * or many hosts are present, or renders a clean concentric ring for a single small subnet.
     */
    private static GraphModel buildMultiHostTopology(List<NmapXmlParser.HostResult> hosts) {
        Map<String, List<NmapXmlParser.HostResult>> bySubnet = new LinkedHashMap<>();
        for (NmapXmlParser.HostResult h : hosts) {
            String key = extractSubnet24(h.ip);
            List<NmapXmlParser.HostResult> list = bySubnet.get(key);
            if (list == null) {
                list = new ArrayList<>();
                bySubnet.put(key, list);
            }
            list.add(h);
        }

        Map<String, GraphNode> nodeMap = new LinkedHashMap<>();
        Map<String, List<String>> childrenMap = new LinkedHashMap<>();
        Map<String, String> parentMap = new HashMap<>();
        List<GraphEdge> edges = new ArrayList<>();
        Set<String> edgeKeys = new HashSet<>();

        GraphNode local = new GraphNode(
                "local", NodeType.LOCAL, "This Device", "", "You",
                ExposureLevel.NEUTRAL, 26f, 0, null, null, null);
        nodeMap.put(local.id, local);
        childrenMap.put(local.id, new ArrayList<>());

        boolean useSubnetNodes = bySubnet.size() > 1 || hosts.size() > 12;
        if (!useSubnetNodes) {
            for (NmapXmlParser.HostResult h : hosts) {
                String hId = "host:" + h.ip;
                if (!nodeMap.containsKey(hId)) {
                    nodeMap.put(hId, makeHostNode(h, 1));
                    childrenMap.put(hId, new ArrayList<>());
                    attachTreeEdge(local.id, hId, formatLatency(h.latencyMs),
                            !"up".equalsIgnoreCase(h.state), childrenMap, parentMap, edges, edgeKeys);
                }
            }
        } else {
            for (Map.Entry<String, List<NmapXmlParser.HostResult>> entry : bySubnet.entrySet()) {
                String subnet = entry.getKey();
                List<NmapXmlParser.HostResult> subHosts = entry.getValue();
                String subId = "subnet:" + subnet;
                GraphNode subNode = new GraphNode(
                        subId, NodeType.SUBNET, subnet, subHosts.size() + " hosts",
                        String.valueOf(subHosts.size()), ExposureLevel.NEUTRAL, 22f, 1,
                        null, null, subHosts);
                nodeMap.put(subId, subNode);
                childrenMap.put(subId, new ArrayList<>());
                attachTreeEdge(local.id, subId, "", false, childrenMap, parentMap, edges, edgeKeys);

                for (NmapXmlParser.HostResult h : subHosts) {
                    String hId = "host:" + h.ip;
                    if (!nodeMap.containsKey(hId)) {
                        nodeMap.put(hId, makeHostNode(h, 2));
                        childrenMap.put(hId, new ArrayList<>());
                        attachTreeEdge(subId, hId, formatLatency(h.latencyMs),
                                !"up".equalsIgnoreCase(h.state), childrenMap, parentMap, edges, edgeKeys);
                    }
                }
            }
        }

        Map<Integer, Integer> ringCounts = new HashMap<>();
        assignTreeDepths(local.id, 0, nodeMap, childrenMap, ringCounts);
        int maxDepth = useSubnetNodes ? 2 : 1;
        List<Float> ringRadii = computeRingRadii(maxDepth, ringCounts);

        Map<String, Integer> weights = new HashMap<>();
        computeLeafWeights(local.id, childrenMap, weights);
        layoutRadialSubtree(local.id, -Math.PI / 2.0, -Math.PI / 2.0 + 2.0 * Math.PI,
                nodeMap, childrenMap, weights, ringRadii);

        String subtitle = useSubnetNodes
                ? String.format(Locale.US, "Subnet topology • %d subnets • %d hosts", bySubnet.size(), hosts.size())
                : String.format(Locale.US, "LAN topology • %d hosts", hosts.size());
        return new GraphModel(Mode.TOPOLOGY, subtitle, true, ringRadii,
                new ArrayList<>(nodeMap.values()), edges, parentMap);
    }

    /**
     * Bipartite Service Exposure Map: Left column = Hosts, Right column = Open Services,
     * linked by curved edges so you immediately see which hosts expose which services.
     */
    private static GraphModel buildServicesModel(List<NmapXmlParser.HostResult> hosts) {
        Map<String, ServiceAggregate> svcMap = new LinkedHashMap<>();
        for (NmapXmlParser.HostResult h : hosts) {
            for (NmapXmlParser.PortResult p : h.ports) {
                if (!p.isOpen()) {
                    continue;
                }
                String key = p.portId + "/" + p.protocol;
                ServiceAggregate agg = svcMap.get(key);
                if (agg == null) {
                    agg = new ServiceAggregate(key, p.portId, p.serviceName, p);
                    svcMap.put(key, agg);
                }
                if (!agg.hosts.contains(h)) {
                    agg.hosts.add(h);
                }
                if (agg.serviceName.isEmpty() && !p.serviceName.isEmpty()) {
                    agg.serviceName = p.serviceName;
                }
            }
        }

        List<ServiceAggregate> services = new ArrayList<>(svcMap.values());
        Collections.sort(services, (a, b) -> {
            int cmp = Integer.compare(b.hosts.size(), a.hosts.size());
            return cmp != 0 ? cmp : Integer.compare(a.portId, b.portId);
        });
        if (services.size() > MAX_SERVICE_SATELLITES) {
            services = services.subList(0, MAX_SERVICE_SATELLITES);
        }

        List<NmapXmlParser.HostResult> sortedHosts = new ArrayList<>(hosts);
        Collections.sort(sortedHosts, (a, b) -> Integer.compare(b.getOpenPortCount(), a.getOpenPortCount()));

        List<GraphNode> nodes = new ArrayList<>();
        List<GraphEdge> edges = new ArrayList<>();

        float colSpacing = 120f;
        float rowSpacing = 64f;
        float hostSpacing = Math.max(76f, (services.size() * rowSpacing) / Math.max(1f, sortedHosts.size()));

        float hostStartY = -((sortedHosts.size() - 1) * hostSpacing) / 2f;
        for (int i = 0; i < sortedHosts.size(); i++) {
            NmapXmlParser.HostResult h = sortedHosts.get(i);
            GraphNode hn = makeHostNode(h, 0);
            hn.x = services.isEmpty() ? 0f : -colSpacing * 0.7f;
            hn.y = hostStartY + i * hostSpacing;
            nodes.add(hn);
        }

        float svcStartY = -((services.size() - 1) * rowSpacing) / 2f;
        for (int i = 0; i < services.size(); i++) {
            ServiceAggregate agg = services.get(i);
            String svcId = "svc:" + agg.key;
            float r = Math.min(24f, 17f + agg.hosts.size() * 1.5f);
            ExposureLevel exp = agg.hosts.size() >= 4 ? ExposureLevel.HIGH
                    : (agg.hosts.size() >= 2 ? ExposureLevel.MEDIUM : ExposureLevel.LOW);
            GraphNode sn = new GraphNode(
                    svcId, NodeType.SERVICE, agg.key, shortLabel(agg.serviceName),
                    String.valueOf(agg.hosts.size()), exp, r, 1,
                    null, agg.samplePort, agg.hosts);
            sn.x = colSpacing * 0.75f;
            sn.y = svcStartY + i * rowSpacing;
            nodes.add(sn);

            for (NmapXmlParser.HostResult h : agg.hosts) {
                edges.add(new GraphEdge("host:" + h.ip, svcId, "", false, true));
            }
        }

        String subtitle = services.isEmpty()
                ? String.format(Locale.US, "Service exposure • %d hosts • no open ports", sortedHosts.size())
                : String.format(Locale.US, "Service exposure • %d hosts • %d services",
                        sortedHosts.size(), services.size());
        return new GraphModel(Mode.SERVICES, subtitle, false, Collections.emptyList(),
                nodes, edges, Collections.emptyMap());
    }

    private static final class ServiceAggregate {
        final String key;
        final int portId;
        String serviceName;
        final NmapXmlParser.PortResult samplePort;
        final List<NmapXmlParser.HostResult> hosts = new ArrayList<>();

        ServiceAggregate(String key, int portId, String serviceName, NmapXmlParser.PortResult samplePort) {
            this.key = key;
            this.portId = portId;
            this.serviceName = serviceName != null ? serviceName : "";
            this.samplePort = samplePort;
        }
    }

    private static GraphNode makeHostNode(NmapXmlParser.HostResult host, int ring) {
        int open = host.getOpenPortCount();
        ExposureLevel exp;
        if (!"up".equalsIgnoreCase(host.state)) {
            exp = ExposureLevel.NEUTRAL;
        } else if (open >= 7) {
            exp = ExposureLevel.HIGH;
        } else if (open >= 3) {
            exp = ExposureLevel.MEDIUM;
        } else {
            exp = ExposureLevel.LOW;
        }
        float radius = Math.min(30f, 20f + open * 1.1f);
        String primary = !host.hostnames.isEmpty() ? shortLabel(host.hostnames.get(0)) : host.ip;
        String secondary = !host.hostnames.isEmpty() ? host.ip
                : (!host.vendor.isEmpty() ? shortLabel(host.vendor) : formatLatency(host.latencyMs));
        return new GraphNode(
                "host:" + host.ip, NodeType.HOST, primary, secondary, String.valueOf(open),
                exp, radius, ring, host, null, null);
    }

    private static void attachTreeEdge(String parentId, String childId, String label, boolean dashed,
                                       Map<String, List<String>> childrenMap,
                                       Map<String, String> parentMap,
                                       List<GraphEdge> edges, Set<String> edgeKeys) {
        String key = parentId + "->" + childId;
        if (edgeKeys.contains(key)) {
            return;
        }
        edgeKeys.add(key);
        if (!parentMap.containsKey(childId)) {
            parentMap.put(childId, parentId);
            List<String> kids = childrenMap.get(parentId);
            if (kids != null && !kids.contains(childId)) {
                kids.add(childId);
            }
        }
        edges.add(new GraphEdge(parentId, childId, label, dashed, false));
    }

    private static boolean isAncestor(String candidateAncestor, String nodeId, Map<String, String> parentMap) {
        String cur = nodeId;
        int guard = 0;
        while (cur != null && guard++ < 64) {
            if (candidateAncestor.equals(cur)) {
                return true;
            }
            cur = parentMap.get(cur);
        }
        return false;
    }

    private static void assignTreeDepths(String nodeId, int depth,
                                         Map<String, GraphNode> nodeMap,
                                         Map<String, List<String>> childrenMap,
                                         Map<Integer, Integer> ringCounts) {
        GraphNode node = nodeMap.get(nodeId);
        if (node == null) {
            return;
        }
        node.ring = depth;
        if (depth > 0) {
            Integer c = ringCounts.get(depth);
            ringCounts.put(depth, c == null ? 1 : c + 1);
        }
        List<String> kids = childrenMap.get(nodeId);
        if (kids != null) {
            for (String childId : kids) {
                assignTreeDepths(childId, depth + 1, nodeMap, childrenMap, ringCounts);
            }
        }
    }

    private static List<Float> computeRingRadii(int maxDepth, Map<Integer, Integer> ringCounts) {
        List<Float> radii = new ArrayList<>();
        float prev = 0f;
        for (int d = 1; d <= maxDepth; d++) {
            int count = ringCounts.containsKey(d) ? ringCounts.get(d) : 1;
            float minForSpacing = (count * 134f) / (float) (2.0 * Math.PI);
            float r = Math.max(prev + BASE_RING_STEP, minForSpacing);
            radii.add(r);
            prev = r;
        }
        return radii;
    }

    private static int computeLeafWeights(String nodeId, Map<String, List<String>> childrenMap,
                                          Map<String, Integer> weights) {
        List<String> kids = childrenMap.get(nodeId);
        if (kids == null || kids.isEmpty()) {
            weights.put(nodeId, 1);
            return 1;
        }
        int sum = 0;
        for (String childId : kids) {
            sum += computeLeafWeights(childId, childrenMap, weights);
        }
        weights.put(nodeId, Math.max(1, sum));
        return Math.max(1, sum);
    }

    private static void layoutRadialSubtree(String nodeId, double startAngle, double endAngle,
                                            Map<String, GraphNode> nodeMap,
                                            Map<String, List<String>> childrenMap,
                                            Map<String, Integer> weights,
                                            List<Float> ringRadii) {
        GraphNode node = nodeMap.get(nodeId);
        if (node == null) {
            return;
        }
        if (node.ring == 0) {
            node.x = 0f;
            node.y = 0f;
        } else {
            double mid = (startAngle + endAngle) / 2.0;
            float r = ringRadii.get(Math.min(node.ring - 1, ringRadii.size() - 1));
            node.x = (float) (Math.cos(mid) * r);
            node.y = (float) (Math.sin(mid) * r);
        }

        List<String> kids = childrenMap.get(nodeId);
        if (kids == null || kids.isEmpty()) {
            return;
        }
        int totalWeight = 0;
        for (String childId : kids) {
            Integer w = weights.get(childId);
            totalWeight += (w != null ? w : 1);
        }
        double span = endAngle - startAngle;
        double cursor = startAngle;
        for (String childId : kids) {
            Integer w = weights.get(childId);
            double slice = span * ((w != null ? w : 1) / (double) Math.max(1, totalWeight));
            layoutRadialSubtree(childId, cursor, cursor + slice, nodeMap, childrenMap, weights, ringRadii);
            cursor += slice;
        }
    }

    static String extractSubnet24(String ip) {
        if (ip == null || ip.isEmpty()) {
            return "Other";
        }
        String[] parts = ip.split("\\.");
        if (parts.length == 4) {
            return parts[0] + "." + parts[1] + "." + parts[2] + ".0/24";
        }
        return "IPv6 / Other";
    }

    private static String formatLatency(Double ms) {
        if (ms == null) {
            return "";
        }
        if (ms < 10.0) {
            return String.format(Locale.US, "%.1fms", ms);
        }
        return String.format(Locale.US, "%.0fms", ms);
    }

    private static String shortLabel(String text) {
        if (text == null) {
            return "";
        }
        String trimmed = text.trim();
        if (trimmed.length() <= 20) {
            return trimmed;
        }
        return trimmed.substring(0, 19) + "…";
    }
}
