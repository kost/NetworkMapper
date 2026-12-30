package org.kost.nmap.android.networkmapper;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.DashPathEffect;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.util.AttributeSet;
import android.view.GestureDetector;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import android.view.animation.DecelerateInterpolator;

import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;

import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Native Canvas interactive network graph view supporting pinch-zoom, pan,
 * tap selection with path highlighting, Focus/Re-center animation, Find-bar filtering,
 * and high-resolution PNG bitmap export.
 */
public class NetworkGraphView extends View {

    public interface OnNodeSelectedListener {
        void onNodeSelected(@Nullable GraphModelBuilder.GraphNode node);
    }

    private static final float MIN_SCALE = 0.22f;
    private static final float MAX_SCALE = 4.0f;

    private final Paint bgPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint ringPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint edgePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint edgeHighlightPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint edgeLabelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint nodeFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint nodeStrokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint haloPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint badgePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint labelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint sublabelPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint emptyPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path tempPath = new Path();
    private final RectF tempRect = new RectF();

    private int colorBg;
    private int colorRing;
    private int colorEdge;
    private int colorEdgeHighlight;
    private int colorLabel;
    private int colorSublabel;
    private int colorLocal;
    private int colorLow;
    private int colorMed;
    private int colorHigh;
    private int colorNeutral;
    private int colorService;
    private int colorSubnet;

    private final float density;
    private final ScaleGestureDetector scaleDetector;
    private final GestureDetector gestureDetector;

    private GraphModelBuilder.GraphModel model;
    private String selectedNodeId;
    private Set<String> highlightedNodes = Collections.emptySet();
    private String searchQueryLower = "";
    private OnNodeSelectedListener selectionListener;

    private float offsetX = 0f;
    private float offsetY = 0f;
    private float scale = 1f;
    private boolean needsFit = true;
    private ValueAnimator cameraAnimator;

    public NetworkGraphView(Context context) {
        this(context, null);
    }

    public NetworkGraphView(Context context, @Nullable AttributeSet attrs) {
        this(context, attrs, 0);
    }

    public NetworkGraphView(Context context, @Nullable AttributeSet attrs, int defStyleAttr) {
        super(context, attrs, defStyleAttr);
        density = getResources().getDisplayMetrics().density;
        loadThemeColors(context);
        initPaints();

        scaleDetector = new ScaleGestureDetector(context, new ScaleGestureDetector.SimpleOnScaleGestureListener() {
            @Override
            public boolean onScale(ScaleGestureDetector detector) {
                cancelCameraAnimation();
                float factor = detector.getScaleFactor();
                float nextScale = clamp(scale * factor, MIN_SCALE, MAX_SCALE);
                float ratio = nextScale / scale;
                float fx = detector.getFocusX() - getWidth() / 2f;
                float fy = detector.getFocusY() - getHeight() / 2f;
                offsetX = fx - (fx - offsetX) * ratio;
                offsetY = fy - (fy - offsetY) * ratio;
                scale = nextScale;
                invalidate();
                return true;
            }
        });

        gestureDetector = new GestureDetector(context, new GestureDetector.SimpleOnGestureListener() {
            @Override
            public boolean onDown(MotionEvent e) {
                return true;
            }

            @Override
            public boolean onScroll(MotionEvent e1, MotionEvent e2, float distanceX, float distanceY) {
                cancelCameraAnimation();
                offsetX -= distanceX;
                offsetY -= distanceY;
                invalidate();
                return true;
            }

            @Override
            public boolean onSingleTapConfirmed(MotionEvent e) {
                handleTap(e.getX(), e.getY());
                return true;
            }

            @Override
            public boolean onDoubleTap(MotionEvent e) {
                fitToScreen(true);
                return true;
            }
        });
    }

    private void loadThemeColors(Context context) {
        colorBg = ContextCompat.getColor(context, R.color.graph_background);
        colorRing = ContextCompat.getColor(context, R.color.graph_ring);
        colorEdge = ContextCompat.getColor(context, R.color.graph_edge);
        colorEdgeHighlight = ContextCompat.getColor(context, R.color.graph_edge_highlight);
        colorLabel = ContextCompat.getColor(context, R.color.graph_label);
        colorSublabel = ContextCompat.getColor(context, R.color.graph_sublabel);
        colorLocal = ContextCompat.getColor(context, R.color.graph_node_local);
        colorLow = ContextCompat.getColor(context, R.color.graph_node_low);
        colorMed = ContextCompat.getColor(context, R.color.graph_node_med);
        colorHigh = ContextCompat.getColor(context, R.color.graph_node_high);
        colorNeutral = ContextCompat.getColor(context, R.color.graph_node_neutral);
        colorService = ContextCompat.getColor(context, R.color.graph_node_service);
        colorSubnet = ContextCompat.getColor(context, R.color.graph_node_subnet);
    }

    private void initPaints() {
        bgPaint.setStyle(Paint.Style.FILL);
        bgPaint.setColor(colorBg);

        ringPaint.setStyle(Paint.Style.STROKE);
        ringPaint.setColor(colorRing);
        ringPaint.setStrokeWidth(1.2f * density);
        ringPaint.setPathEffect(new DashPathEffect(new float[]{8f * density, 6f * density}, 0f));

        edgePaint.setStyle(Paint.Style.STROKE);
        edgePaint.setColor(colorEdge);
        edgePaint.setStrokeWidth(1.8f * density);
        edgePaint.setStrokeCap(Paint.Cap.ROUND);

        edgeHighlightPaint.setStyle(Paint.Style.STROKE);
        edgeHighlightPaint.setColor(colorEdgeHighlight);
        edgeHighlightPaint.setStrokeWidth(3.0f * density);
        edgeHighlightPaint.setStrokeCap(Paint.Cap.ROUND);

        edgeLabelPaint.setColor(colorSublabel);
        edgeLabelPaint.setTextSize(9.5f * density);
        edgeLabelPaint.setTypeface(Typeface.MONOSPACE);
        edgeLabelPaint.setTextAlign(Paint.Align.CENTER);

        nodeFillPaint.setStyle(Paint.Style.FILL);

        nodeStrokePaint.setStyle(Paint.Style.STROKE);
        nodeStrokePaint.setStrokeWidth(2.0f * density);

        haloPaint.setStyle(Paint.Style.STROKE);
        haloPaint.setStrokeWidth(3.5f * density);

        badgePaint.setColor(Color.WHITE);
        badgePaint.setTypeface(Typeface.DEFAULT_BOLD);
        badgePaint.setTextAlign(Paint.Align.CENTER);

        labelPaint.setColor(colorLabel);
        labelPaint.setTypeface(Typeface.create(Typeface.MONOSPACE, Typeface.BOLD));
        labelPaint.setTextAlign(Paint.Align.CENTER);

        sublabelPaint.setColor(colorSublabel);
        sublabelPaint.setTypeface(Typeface.MONOSPACE);
        sublabelPaint.setTextAlign(Paint.Align.CENTER);

        emptyPaint.setColor(colorSublabel);
        emptyPaint.setTextSize(13.5f * density);
        emptyPaint.setTextAlign(Paint.Align.CENTER);
    }

    public void setOnNodeSelectedListener(@Nullable OnNodeSelectedListener listener) {
        this.selectionListener = listener;
    }

    public void setGraphModel(@Nullable GraphModelBuilder.GraphModel newModel) {
        this.model = newModel;
        this.selectedNodeId = null;
        this.highlightedNodes = Collections.emptySet();
        this.needsFit = true;
        if (getWidth() > 0 && getHeight() > 0) {
            fitToScreen(false);
        }
        invalidate();
    }

    @Nullable
    public GraphModelBuilder.GraphModel getGraphModel() {
        return model;
    }

    public void setSearchQuery(@Nullable String query) {
        String next = query != null ? query.trim().toLowerCase(Locale.US) : "";
        if (!next.equals(searchQueryLower)) {
            searchQueryLower = next;
            invalidate();
        }
    }

    public void clearSelection() {
        if (selectedNodeId != null) {
            selectedNodeId = null;
            highlightedNodes = Collections.emptySet();
            invalidate();
            if (selectionListener != null) {
                selectionListener.onNodeSelected(null);
            }
        }
    }

    public void focusOnNode(@Nullable String nodeId) {
        if (model == null || nodeId == null) {
            return;
        }
        GraphModelBuilder.GraphNode node = model.nodeById.get(nodeId);
        if (node == null) {
            return;
        }
        selectedNodeId = nodeId;
        highlightedNodes = model.computeHighlightedNodeIds(nodeId);
        float targetScale = clamp(Math.max(scale, 1.35f), MIN_SCALE, 2.2f);
        float targetOffsetX = -node.x * targetScale;
        float targetOffsetY = -node.y * targetScale;
        animateCameraTo(targetOffsetX, targetOffsetY, targetScale);
    }

    public void fitToScreen(boolean animate) {
        if (model == null || getWidth() <= 0 || getHeight() <= 0) {
            needsFit = true;
            return;
        }
        needsFit = false;
        float worldW = Math.max(1f, model.maxX - model.minX);
        float worldH = Math.max(1f, model.maxY - model.minY);
        float cx = (model.minX + model.maxX) / 2f;
        float cy = (model.minY + model.maxY) / 2f;

        float topOverlayReserve = 64f * density;
        float usableW = getWidth() * 0.92f;
        float usableH = Math.max(100f, getHeight() - topOverlayReserve) * 0.90f;
        float targetScale = clamp(Math.min(usableW / worldW, usableH / worldH), MIN_SCALE, 2.2f);
        float targetOffsetX = -cx * targetScale;
        float targetOffsetY = -cy * targetScale + topOverlayReserve / 2f;

        if (animate) {
            animateCameraTo(targetOffsetX, targetOffsetY, targetScale);
        } else {
            cancelCameraAnimation();
            scale = targetScale;
            offsetX = targetOffsetX;
            offsetY = targetOffsetY;
            invalidate();
        }
    }

    private void animateCameraTo(float endOffsetX, float endOffsetY, float endScale) {
        cancelCameraAnimation();
        final float startX = offsetX;
        final float startY = offsetY;
        final float startS = scale;
        cameraAnimator = ValueAnimator.ofFloat(0f, 1f);
        cameraAnimator.setDuration(260L);
        cameraAnimator.setInterpolator(new DecelerateInterpolator());
        cameraAnimator.addUpdateListener(anim -> {
            float t = (float) anim.getAnimatedValue();
            offsetX = startX + (endOffsetX - startX) * t;
            offsetY = startY + (endOffsetY - startY) * t;
            scale = startS + (endScale - startS) * t;
            invalidate();
        });
        cameraAnimator.start();
    }

    private void cancelCameraAnimation() {
        if (cameraAnimator != null) {
            cameraAnimator.cancel();
            cameraAnimator = null;
        }
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        if (needsFit && w > 0 && h > 0) {
            fitToScreen(false);
        }
    }

    @Override
    public boolean onTouchEvent(MotionEvent event) {
        if (getParent() != null) {
            getParent().requestDisallowInterceptTouchEvent(true);
        }
        boolean handled = scaleDetector.onTouchEvent(event);
        if (!scaleDetector.isInProgress()) {
            handled |= gestureDetector.onTouchEvent(event);
        }
        if (event.getAction() == MotionEvent.ACTION_UP) {
            performClick();
        }
        return handled || super.onTouchEvent(event);
    }

    @Override
    public boolean performClick() {
        return super.performClick();
    }

    private void handleTap(float screenX, float screenY) {
        if (model == null) {
            return;
        }
        float wx = (screenX - getWidth() / 2f - offsetX) / scale;
        float wy = (screenY - getHeight() / 2f - offsetY) / scale;
        float slopWorld = (14f * density) / scale;

        GraphModelBuilder.GraphNode hit = null;
        float bestDistSq = Float.MAX_VALUE;
        for (int i = model.nodes.size() - 1; i >= 0; i--) {
            GraphModelBuilder.GraphNode n = model.nodes.get(i);
            float dx = wx - n.x;
            float dy = wy - n.y;
            float distSq = dx * dx + dy * dy;
            float hitRadius = n.radius + slopWorld;
            if (distSq <= hitRadius * hitRadius && distSq < bestDistSq) {
                bestDistSq = distSq;
                hit = n;
            }
        }

        if (hit != null) {
            selectedNodeId = hit.id;
            highlightedNodes = model.computeHighlightedNodeIds(hit.id);
        } else {
            selectedNodeId = null;
            highlightedNodes = Collections.emptySet();
        }
        invalidate();
        if (selectionListener != null) {
            selectionListener.onNodeSelected(hit);
        }
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        if (needsFit && model != null && getWidth() > 0 && getHeight() > 0) {
            fitToScreen(false);
        }
        renderGraph(canvas, getWidth(), getHeight(), offsetX, offsetY, scale, false);
    }

    /**
     * Renders the full fitted graph to a clean high-resolution Bitmap for PNG export.
     */
    @Nullable
    public Bitmap renderToBitmap(int maxSizePx) {
        if (model == null) {
            return null;
        }
        float worldW = Math.max(200f, model.maxX - model.minX);
        float worldH = Math.max(200f, model.maxY - model.minY);
        float aspect = worldW / worldH;
        int bmpW;
        int bmpH;
        if (aspect >= 1f) {
            bmpW = maxSizePx;
            bmpH = Math.max(640, Math.round(maxSizePx / Math.min(aspect, 2.2f)));
        } else {
            bmpH = maxSizePx;
            bmpW = Math.max(640, Math.round(maxSizePx * Math.max(aspect, 0.5f)));
        }

        Bitmap bmp = Bitmap.createBitmap(bmpW, bmpH, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(bmp);

        float cx = (model.minX + model.maxX) / 2f;
        float cy = (model.minY + model.maxY) / 2f;
        float fitScale = Math.min((bmpW * 0.88f) / worldW, (bmpH * 0.82f) / worldH);
        float ox = -cx * fitScale;
        float oy = -cy * fitScale + 18f;

        renderGraph(canvas, bmpW, bmpH, ox, oy, fitScale, true);

        // Draw crisp title & subtitle header on exported PNG
        Paint headerPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        headerPaint.setColor(colorLabel);
        headerPaint.setTextSize(28f);
        headerPaint.setTypeface(Typeface.create(Typeface.DEFAULT, Typeface.BOLD));
        canvas.drawText("NetworkMapper — " + model.subtitle, 32f, 48f, headerPaint);

        return bmp;
    }

    private void renderGraph(Canvas canvas, int viewW, int viewH,
                             float ox, float oy, float s, boolean forExport) {
        canvas.drawRect(0f, 0f, viewW, viewH, bgPaint);

        if (model == null || model.nodes.isEmpty()) {
            String msg = getContext().getString(R.string.graph_empty);
            canvas.drawText(msg, viewW / 2f, viewH / 2f, emptyPaint);
            return;
        }

        final boolean hasSelection = !forExport && selectedNodeId != null;
        final boolean hasSearch = !forExport && !searchQueryLower.isEmpty();
        final Set<String> searchMatchedIds = new HashSet<>();
        if (hasSearch) {
            for (GraphModelBuilder.GraphNode n : model.nodes) {
                if (n.matchesQuery(searchQueryLower)) {
                    searchMatchedIds.add(n.id);
                }
            }
        }

        float centerX = viewW / 2f + ox;
        float centerY = viewH / 2f + oy;

        // 1. Concentric Zenmap-style rings
        if (model.drawConcentricRings) {
            for (float r : model.ringRadii) {
                canvas.drawCircle(centerX, centerY, r * s, ringPaint);
            }
        }

        // 2. Edges
        DashPathEffect dashedEffect = new DashPathEffect(new float[]{7f * density, 5f * density}, 0f);
        for (GraphModelBuilder.GraphEdge edge : model.edges) {
            GraphModelBuilder.GraphNode from = model.nodeById.get(edge.fromId);
            GraphModelBuilder.GraphNode to = model.nodeById.get(edge.toId);
            if (from == null || to == null) {
                continue;
            }
            float x1 = centerX + from.x * s;
            float y1 = centerY + from.y * s;
            float x2 = centerX + to.x * s;
            float y2 = centerY + to.y * s;

            boolean isHighlighted = hasSelection && model.isEdgeHighlighted(edge, highlightedNodes, selectedNodeId);
            boolean isSearchRelevant = hasSearch && (searchMatchedIds.contains(edge.fromId) || searchMatchedIds.contains(edge.toId));

            Paint p = isHighlighted ? edgeHighlightPaint : edgePaint;
            int alpha;
            if (hasSelection) {
                alpha = isHighlighted ? 255 : 48;
            } else if (hasSearch) {
                alpha = isSearchRelevant ? 230 : 40;
            } else {
                alpha = 190;
            }
            p.setAlpha(alpha);
            p.setPathEffect(edge.dashed ? dashedEffect : null);

            if (edge.curved) {
                tempPath.reset();
                tempPath.moveTo(x1, y1);
                float midX = (x1 + x2) / 2f;
                tempPath.cubicTo(midX, y1, midX, y2, x2, y2);
                canvas.drawPath(tempPath, p);
            } else {
                canvas.drawLine(x1, y1, x2, y2, p);
            }

            if (!edge.label.isEmpty() && s >= 0.55f && alpha >= 140) {
                float mx = (x1 + x2) / 2f;
                float my = (y1 + y2) / 2f - 4f * density;
                edgeLabelPaint.setAlpha(alpha);
                canvas.drawText(edge.label, mx, my, edgeLabelPaint);
            }
        }

        // 3. Nodes
        float badgeTextScale = clamp(s, 0.65f, 1.35f);
        float labelTextSize = clamp(9.5f * density * clamp(s, 0.72f, 1.25f), 7.5f * density, 13f * density);
        float subTextSize = clamp(8.0f * density * clamp(s, 0.72f, 1.25f), 6.5f * density, 11f * density);
        labelPaint.setTextSize(labelTextSize);
        sublabelPaint.setTextSize(subTextSize);

        for (GraphModelBuilder.GraphNode node : model.nodes) {
            float sx = centerX + node.x * s;
            float sy = centerY + node.y * s;
            float r = node.radius * s;

            boolean isSelected = hasSelection && node.id.equals(selectedNodeId);
            boolean isConnected = hasSelection && highlightedNodes.contains(node.id);
            boolean isSearchMatch = hasSearch && searchMatchedIds.contains(node.id);

            int alpha;
            if (hasSelection) {
                alpha = (isSelected || isConnected) ? 255 : 58;
            } else if (hasSearch) {
                alpha = isSearchMatch ? 255 : 52;
            } else {
                alpha = 255;
            }

            int fillColor = resolveNodeColor(node);

            // Selection or Search match outer halo
            if (isSelected || isSearchMatch) {
                haloPaint.setColor(isSearchMatch && !isSelected ? 0xFFF59E0B : colorEdgeHighlight);
                haloPaint.setAlpha(240);
                canvas.drawCircle(sx, sy, r + 5f * density, haloPaint);
            }

            drawNodeShape(canvas, node, sx, sy, r, fillColor, alpha);

            // Badge inside node
            if (!node.badge.isEmpty() && r >= 6.5f * density) {
                badgePaint.setTextSize(Math.min(r * 0.95f, 11.5f * density * badgeTextScale));
                badgePaint.setColor(node.type == GraphModelBuilder.NodeType.GHOST ? colorSublabel : Color.WHITE);
                badgePaint.setAlpha(alpha);
                Paint.FontMetrics fm = badgePaint.getFontMetrics();
                float textY = sy - (fm.ascent + fm.descent) / 2f;
                canvas.drawText(node.badge, sx, textY, badgePaint);
            }

            // Labels: side-aligned for bipartite Services columns, centered below for radial Topology
            if (s >= 0.42f || isSelected || isSearchMatch || forExport) {
                boolean sideLabelRight = (model.mode == GraphModelBuilder.Mode.SERVICES
                        && node.type == GraphModelBuilder.NodeType.SERVICE);
                boolean sideLabelLeft = (model.mode == GraphModelBuilder.Mode.SERVICES
                        && node.type == GraphModelBuilder.NodeType.HOST);
                labelPaint.setAlpha(alpha);
                sublabelPaint.setAlpha(alpha);
                if (sideLabelRight || sideLabelLeft) {
                    labelPaint.setTextAlign(sideLabelRight ? Paint.Align.LEFT : Paint.Align.RIGHT);
                    sublabelPaint.setTextAlign(sideLabelRight ? Paint.Align.LEFT : Paint.Align.RIGHT);
                    float lx = sideLabelRight ? (sx + r + 8f * density) : (sx - r - 8f * density);
                    if (!node.sublabel.isEmpty() && (s >= 0.50f || isSelected || isSearchMatch || forExport)) {
                        canvas.drawText(node.label, lx, sy - 1f * density, labelPaint);
                        canvas.drawText(node.sublabel, lx, sy + subTextSize + 1f * density, sublabelPaint);
                    } else {
                        canvas.drawText(node.label, lx, sy + labelTextSize * 0.35f, labelPaint);
                    }
                    labelPaint.setTextAlign(Paint.Align.CENTER);
                    sublabelPaint.setTextAlign(Paint.Align.CENTER);
                } else {
                    float labelY = sy + r + labelTextSize + 3f * density;
                    canvas.drawText(node.label, sx, labelY, labelPaint);
                    if (!node.sublabel.isEmpty() && (s >= 0.55f || isSelected || isSearchMatch || forExport)) {
                        canvas.drawText(node.sublabel, sx, labelY + subTextSize + 2f * density, sublabelPaint);
                    }
                }
            }
        }
    }

    private void drawNodeShape(Canvas canvas, GraphModelBuilder.GraphNode node,
                               float sx, float sy, float r, int fillColor, int alpha) {
        switch (node.type) {
            case LOCAL:
                nodeFillPaint.setColor(fillColor);
                nodeFillPaint.setAlpha(alpha);
                canvas.drawCircle(sx, sy, r, nodeFillPaint);
                nodeStrokePaint.setColor(fillColor);
                nodeStrokePaint.setAlpha(Math.min(alpha, 120));
                nodeStrokePaint.setPathEffect(null);
                canvas.drawCircle(sx, sy, r + 4f * density, nodeStrokePaint);
                break;

            case ROUTER:
                tempPath.reset();
                tempPath.moveTo(sx, sy - r);
                tempPath.lineTo(sx + r, sy);
                tempPath.lineTo(sx, sy + r);
                tempPath.lineTo(sx - r, sy);
                tempPath.close();
                nodeFillPaint.setColor(fillColor);
                nodeFillPaint.setAlpha(alpha);
                canvas.drawPath(tempPath, nodeFillPaint);
                break;

            case SERVICE:
                tempRect.set(sx - r, sy - r * 0.82f, sx + r, sy + r * 0.82f);
                nodeFillPaint.setColor(fillColor);
                nodeFillPaint.setAlpha(alpha);
                canvas.drawRoundRect(tempRect, 6f * density, 6f * density, nodeFillPaint);
                break;

            case SUBNET:
                tempRect.set(sx - r * 1.15f, sy - r * 0.8f, sx + r * 1.15f, sy + r * 0.8f);
                nodeFillPaint.setColor(fillColor);
                nodeFillPaint.setAlpha(alpha);
                canvas.drawRoundRect(tempRect, r * 0.8f, r * 0.8f, nodeFillPaint);
                break;

            case GHOST:
                nodeFillPaint.setColor(colorBg);
                nodeFillPaint.setAlpha(alpha);
                canvas.drawCircle(sx, sy, r, nodeFillPaint);
                nodeStrokePaint.setColor(colorNeutral);
                nodeStrokePaint.setAlpha(alpha);
                nodeStrokePaint.setPathEffect(new DashPathEffect(new float[]{4f * density, 4f * density}, 0f));
                canvas.drawCircle(sx, sy, r, nodeStrokePaint);
                nodeStrokePaint.setPathEffect(null);
                break;

            case HOST:
            default:
                nodeFillPaint.setColor(fillColor);
                nodeFillPaint.setAlpha(alpha);
                canvas.drawCircle(sx, sy, r, nodeFillPaint);
                break;
        }
    }

    private int resolveNodeColor(GraphModelBuilder.GraphNode node) {
        switch (node.type) {
            case LOCAL:
                return colorLocal;
            case SUBNET:
                return colorSubnet;
            case ROUTER:
            case GHOST:
                return colorNeutral;
            case SERVICE:
                if (node.exposure == GraphModelBuilder.ExposureLevel.HIGH) return colorHigh;
                if (node.exposure == GraphModelBuilder.ExposureLevel.MEDIUM) return colorMed;
                return colorService;
            case HOST:
            default:
                switch (node.exposure) {
                    case HIGH:
                        return colorHigh;
                    case MEDIUM:
                        return colorMed;
                    case LOW:
                        return colorLow;
                    case NEUTRAL:
                    default:
                        return colorNeutral;
                }
        }
    }

    private static float clamp(float val, float min, float max) {
        return Math.max(min, Math.min(max, val));
    }
}
