package org.kost.nmap.android.networkmapper;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Typeface;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.core.content.ContextCompat;

import com.google.android.material.card.MaterialCardView;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Renders parsed Nmap XML reports into expandable Material 3 host & port cards.
 */
public final class HostViewRenderer {

    private HostViewRenderer() {
    }

    public static void render(Context context, LinearLayout container,
                              NmapXmlParser.ScanReport report, String searchQuery) {
        container.removeAllViews();

        if (report == null) {
            container.addView(buildEmptyMessage(context, context.getString(R.string.hosts_empty)));
            return;
        }

        String lowerQuery = searchQuery != null ? searchQuery.trim().toLowerCase(Locale.US) : "";
        List<NmapXmlParser.HostResult> matchingHosts = new ArrayList<>();
        for (NmapXmlParser.HostResult h : report.hosts) {
            if (h.matchesQuery(lowerQuery)) {
                matchingHosts.add(h);
            }
        }

        // Summary line
        TextView summaryView = new TextView(context);
        String summaryText = (report.elapsed != null && !report.elapsed.isEmpty())
                ? context.getString(R.string.hosts_summary_elapsed,
                        report.hostsUp, report.getTotalOpenPorts(), report.elapsed)
                : context.getString(R.string.hosts_summary,
                        report.hostsUp, report.getTotalOpenPorts());
        summaryView.setText(summaryText);
        summaryView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        summaryView.setTextColor(ContextCompat.getColor(context, R.color.command_preview_text));
        summaryView.setPadding(dp(context, 4), dp(context, 2), dp(context, 4), dp(context, 8));
        container.addView(summaryView);

        if (matchingHosts.isEmpty()) {
            container.addView(buildEmptyMessage(context,
                    lowerQuery.isEmpty()
                            ? context.getString(R.string.hosts_empty)
                            : context.getString(R.string.hosts_no_match)));
            return;
        }

        boolean defaultExpanded = matchingHosts.size() <= 5 || !lowerQuery.isEmpty();
        for (NmapXmlParser.HostResult host : matchingHosts) {
            container.addView(buildHostCard(context, host, lowerQuery, defaultExpanded));
        }
    }

    private static View buildHostCard(Context context, NmapXmlParser.HostResult host,
                                      String lowerQuery, boolean startExpanded) {
        MaterialCardView card = new MaterialCardView(context);
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.bottomMargin = dp(context, 8);
        card.setLayoutParams(cardLp);
        card.setRadius(dp(context, 12));
        card.setCardElevation(0f);
        card.setStrokeWidth(dp(context, 1));
        card.setStrokeColor(ContextCompat.getColor(context, R.color.host_card_stroke));
        card.setCardBackgroundColor(ContextCompat.getColor(context, R.color.host_card_background));

        LinearLayout cardBody = new LinearLayout(context);
        cardBody.setOrientation(LinearLayout.VERTICAL);
        cardBody.setPadding(dp(context, 12), dp(context, 10), dp(context, 12), dp(context, 10));
        card.addView(cardBody);

        // Header row: host title + open count badge + chevron
        LinearLayout header = new LinearLayout(context);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        cardBody.addView(header);

        TextView titleView = new TextView(context);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        titleView.setLayoutParams(titleLp);
        titleView.setText(host.getDisplayTitle());
        titleView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        titleView.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        header.addView(titleView);

        TextView badgeView = new TextView(context);
        int openCount = host.getOpenPortCount();
        badgeView.setText(String.format(Locale.US, "%d open", openCount));
        badgeView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        badgeView.setTypeface(Typeface.DEFAULT_BOLD);
        badgeView.setTextColor(ContextCompat.getColor(context,
                openCount > 0 ? R.color.port_open_text : R.color.port_closed_text));
        badgeView.setPadding(dp(context, 8), 0, dp(context, 8), 0);
        header.addView(badgeView);

        TextView chevronView = new TextView(context);
        chevronView.setText(startExpanded ? "▾" : "▸");
        chevronView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        header.addView(chevronView);

        // Metadata line (latency, MAC/vendor, OS, extra ports)
        StringBuilder meta = new StringBuilder();
        if (!host.state.isEmpty()) {
            meta.append("State: ").append(host.state);
        }
        if (host.latencyMs != null) {
            if (meta.length() > 0) meta.append(" • ");
            meta.append(String.format(Locale.US, "%.2f ms", host.latencyMs));
        }
        if (!host.mac.isEmpty()) {
            if (meta.length() > 0) meta.append("\n");
            meta.append("MAC: ").append(host.mac);
            if (!host.vendor.isEmpty()) {
                meta.append(" (").append(host.vendor).append(")");
            }
        }
        if (!host.osGuess.isEmpty()) {
            if (meta.length() > 0) meta.append("\n");
            meta.append("OS: ").append(host.osGuess);
        }
        if (!host.extraPortsSummary.isEmpty()) {
            if (meta.length() > 0) meta.append("\n");
            meta.append("Other ports: ").append(host.extraPortsSummary);
        }

        if (meta.length() > 0) {
            TextView metaView = new TextView(context);
            metaView.setText(meta.toString());
            metaView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.5f);
            metaView.setTextColor(ContextCompat.getColor(context, R.color.command_preview_text));
            metaView.setPadding(0, dp(context, 4), 0, 0);
            cardBody.addView(metaView);
        }

        // Expandable details section (ports + host scripts)
        LinearLayout details = new LinearLayout(context);
        details.setOrientation(LinearLayout.VERTICAL);
        details.setPadding(0, dp(context, 6), 0, 0);
        details.setVisibility(startExpanded ? View.VISIBLE : View.GONE);
        cardBody.addView(details);

        for (NmapXmlParser.PortResult port : host.ports) {
            if (!lowerQuery.isEmpty() && !port.matchesQuery(lowerQuery)
                    && !host.ip.toLowerCase(Locale.US).contains(lowerQuery)
                    && !host.getDisplayTitle().toLowerCase(Locale.US).contains(lowerQuery)) {
                continue;
            }
            details.addView(buildPortRow(context, port));
        }

        for (NmapXmlParser.ScriptResult script : host.hostScripts) {
            details.addView(buildScriptRow(context, script));
        }

        card.setOnClickListener(v -> {
            boolean show = details.getVisibility() != View.VISIBLE;
            details.setVisibility(show ? View.VISIBLE : View.GONE);
            chevronView.setText(show ? "▾" : "▸");
        });

        card.setOnLongClickListener(v -> {
            if (!host.ip.isEmpty()) {
                ClipboardManager cm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("IP", host.ip));
                    Toast.makeText(context, context.getString(R.string.toast_host_copied, host.ip),
                            Toast.LENGTH_SHORT).show();
                }
            }
            return true;
        });

        return card;
    }

    private static View buildPortRow(Context context, NmapXmlParser.PortResult port) {
        LinearLayout wrapper = new LinearLayout(context);
        wrapper.setOrientation(LinearLayout.VERTICAL);
        wrapper.setPadding(0, dp(context, 3), 0, dp(context, 3));

        LinearLayout row = new LinearLayout(context);
        row.setOrientation(LinearLayout.HORIZONTAL);
        wrapper.addView(row);

        TextView portCol = new TextView(context);
        portCol.setText(String.format(Locale.US, "%-9s", port.portId + "/" + port.protocol));
        portCol.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        portCol.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        row.addView(portCol);

        TextView stateCol = new TextView(context);
        stateCol.setText(String.format(Locale.US, "%-10s", port.state));
        stateCol.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        stateCol.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        int stateColorRes;
        if ("open".equalsIgnoreCase(port.state)) {
            stateColorRes = R.color.port_open_text;
        } else if (port.state.toLowerCase(Locale.US).contains("filtered")) {
            stateColorRes = R.color.port_filtered_text;
        } else {
            stateColorRes = R.color.port_closed_text;
        }
        stateCol.setTextColor(ContextCompat.getColor(context, stateColorRes));
        row.addView(stateCol);

        TextView svcCol = new TextView(context);
        String svcText = port.serviceDetail.isEmpty()
                ? port.serviceName
                : (port.serviceName.isEmpty() ? port.serviceDetail : port.serviceName + "  " + port.serviceDetail);
        svcCol.setText(svcText);
        svcCol.setTypeface(Typeface.MONOSPACE);
        svcCol.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        svcCol.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        row.addView(svcCol);

        for (NmapXmlParser.ScriptResult sc : port.scripts) {
            wrapper.addView(buildScriptRow(context, sc));
        }

        return wrapper;
    }

    private static View buildScriptRow(Context context, NmapXmlParser.ScriptResult script) {
        TextView tv = new TextView(context);
        tv.setText(context.getString(R.string.host_script_line, script.id, script.output));
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f);
        tv.setTextColor(ContextCompat.getColor(context, R.color.command_preview_text));
        tv.setPadding(dp(context, 12), dp(context, 2), 0, dp(context, 2));
        tv.setTextIsSelectable(true);
        return tv;
    }

    private static TextView buildEmptyMessage(Context context, String msg) {
        TextView tv = new TextView(context);
        tv.setText(msg);
        tv.setGravity(Gravity.CENTER);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        tv.setTextColor(ContextCompat.getColor(context, R.color.command_preview_text));
        tv.setPadding(dp(context, 16), dp(context, 32), dp(context, 16), dp(context, 32));
        return tv;
    }

    private static int dp(Context context, int dp) {
        return Math.round(dp * context.getResources().getDisplayMetrics().density);
    }
}
