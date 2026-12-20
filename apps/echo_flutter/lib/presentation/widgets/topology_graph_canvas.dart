import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../application/models.dart';
import '../../infrastructure/i18n/lang_pack_store.dart';
import '../theme/echo_theme_tokens.dart';

/// Interactive real-time vector topology canvas rendering exact connection paths from
/// the local ECHO account to home/federated nodes, direct contacts, and multi-hop groups.
class TopologyGraphCanvas extends StatefulWidget {
  const TopologyGraphCanvas({
    super.key,
    required this.graph,
    required this.tokens,
    required this.strings,
  });

  final TopologyGraphView graph;
  final EchoThemeTokens tokens;
  final EchoStrings strings;

  @override
  State<TopologyGraphCanvas> createState() => _TopologyGraphCanvasState();
}

class _TopologyGraphCanvasState extends State<TopologyGraphCanvas> {
  String? _selectedNodeId;

  Map<String, Offset> _computeLayout(Size size) {
    final nodes = widget.graph.nodes;
    final positions = <String, Offset>{};
    if (nodes.isEmpty) return positions;

    final selfNodes = nodes.where((n) => n.kind == 'self').toList();
    final midNodes = nodes
        .where((n) => n.kind == 'home_node' || n.kind == 'remote_node' || n.kind == 'group')
        .toList();
    final peerNodes = nodes.where((n) => n.kind == 'peer').toList();

    final padX = 88.0;
    final padY = 44.0;
    final usableH = math.max(120.0, size.height - padY * 2);

    void placeColumn(List<TopologyNodeView> list, double x) {
      if (list.isEmpty) return;
      final step = usableH / (list.length + 1);
      for (var i = 0; i < list.length; i++) {
        positions[list[i].id] = Offset(x, padY + step * (i + 1));
      }
    }

    placeColumn(selfNodes, padX);
    placeColumn(midNodes, size.width * 0.48);
    placeColumn(peerNodes, size.width - padX);
    return positions;
  }

  @override
  Widget build(BuildContext context) {
    final t = widget.tokens;
    final s = widget.strings;
    final nodeCount = widget.graph.nodes.length;
    final peerCount = widget.graph.nodes.where((n) => n.kind == 'peer').length;
    final midCount = widget.graph.nodes
        .where((n) => n.kind == 'home_node' || n.kind == 'remote_node' || n.kind == 'group')
        .length;
    final canvasHeight = math.max(300.0, math.max(peerCount, midCount) * 74.0 + 84.0);

    TopologyNodeView? selectedNode;
    if (_selectedNodeId != null) {
      for (final n in widget.graph.nodes) {
        if (n.id == _selectedNodeId) {
          selectedNode = n;
          break;
        }
      }
    }

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        // Legend strip
        Wrap(
          spacing: 14,
          runSpacing: 6,
          children: [
            _legendChip(t.accentPrimary, s.t('topology.legendHome')),
            _legendChip(t.routeDirect, s.t('topology.legendDirect')),
            _legendChip(t.routeMesh, s.t('topology.legendFederation')),
            _legendChip(t.accentPqcBadge, s.t('topology.legendGroupHop')),
          ],
        ),
        const SizedBox(height: 10),
        Container(
          height: canvasHeight.clamp(300.0, 560.0),
          decoration: BoxDecoration(
            color: t.surfaceBgPrimary,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: t.borderSubtle),
          ),
          clipBehavior: Clip.antiAlias,
          child: LayoutBuilder(
            builder: (ctx, constraints) {
              final canvasSize = Size(
                math.max(640.0, constraints.maxWidth),
                canvasHeight,
              );
              final positions = _computeLayout(canvasSize);
              return InteractiveViewer(
                minScale: 0.65,
                maxScale: 2.2,
                boundaryMargin: const EdgeInsets.all(40),
                child: GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTapDown: (details) {
                    final tap = details.localPosition;
                    String? hit;
                    for (final entry in positions.entries) {
                      if ((entry.value - tap).distance <= 40) {
                        hit = entry.key;
                        break;
                      }
                    }
                    setState(() => _selectedNodeId = hit);
                  },
                  child: CustomPaint(
                    size: canvasSize,
                    painter: _TopologyVectorPainter(
                      graph: widget.graph,
                      positions: positions,
                      selectedNodeId: _selectedNodeId,
                      tokens: t,
                    ),
                  ),
                ),
              );
            },
          ),
        ),
        const SizedBox(height: 8),
        Row(
          children: [
            Expanded(
              child: Text(
                selectedNode == null
                    ? s.t('topology.canvasSummary', {
                        'nodes': nodeCount,
                        'edges': widget.graph.edges.length,
                      })
                    : '${selectedNode.label} · ${selectedNode.subtitle}',
                maxLines: 2,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontSize: 12, color: t.textSecondary),
              ),
            ),
            Text(
              'TTL <= ${widget.graph.maxHops}',
              style: TextStyle(
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                color: t.accentPrimary,
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _legendChip(Color color, String label) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          width: 10,
          height: 3,
          decoration: BoxDecoration(color: color, borderRadius: BorderRadius.circular(2)),
        ),
        const SizedBox(width: 5),
        Text(label, style: TextStyle(fontSize: 11.5, color: widget.tokens.textSecondary)),
      ],
    );
  }
}

class _TopologyVectorPainter extends CustomPainter {
  const _TopologyVectorPainter({
    required this.graph,
    required this.positions,
    required this.selectedNodeId,
    required this.tokens,
  });

  final TopologyGraphView graph;
  final Map<String, Offset> positions;
  final String? selectedNodeId;
  final EchoThemeTokens tokens;

  Color _edgeColor(String kind) => switch (kind) {
        'direct' => tokens.routeDirect,
        'federation' => tokens.routeMesh,
        'group_hop' => tokens.accentPqcBadge,
        'group_member' => tokens.textSecondary.withValues(alpha: 0.65),
        _ => tokens.accentPrimary,
      };

  Color _nodeColor(String kind) => switch (kind) {
        'self' => tokens.accentPrimary,
        'home_node' => tokens.routeDirect,
        'remote_node' => tokens.routeMesh,
        'group' => tokens.accentPqcBadge,
        _ => tokens.surfaceBgElevated,
      };

  @override
  void paint(Canvas canvas, Size size) {
    // 1. Subtle architectural grid backdrop
    final gridPaint = Paint()
      ..color = tokens.borderSubtle.withValues(alpha: 0.35)
      ..strokeWidth = 0.6;
    const step = 32.0;
    for (double x = 0; x < size.width; x += step) {
      canvas.drawLine(Offset(x, 0), Offset(x, size.height), gridPaint);
    }
    for (double y = 0; y < size.height; y += step) {
      canvas.drawLine(Offset(0, y), Offset(size.width, y), gridPaint);
    }

    // 2. Draw directed vector edges (cubic Bezier curves + arrowheads + labels)
    for (final edge in graph.edges) {
      final p0 = positions[edge.from];
      final p1 = positions[edge.to];
      if (p0 == null || p1 == null) continue;

      final color = _edgeColor(edge.kind);
      final isHop = edge.kind == 'group_hop';
      final paint = Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = isHop ? 2.4 : 1.7
        ..strokeCap = StrokeCap.round;

      final path = Path()..moveTo(p0.dx, p0.dy);
      final dx = p1.dx - p0.dx;
      final dy = p1.dy - p0.dy;
      late Offset ctrl1;
      late Offset ctrl2;
      if (dx.abs() < 24) {
        // Same-column hop (e.g. peer-to-peer multi-hop chain on the right column): bow outward!
        final bow = 46.0 + (edge.hopIndex * 10.0);
        ctrl1 = Offset(p0.dx - bow, p0.dy + dy * 0.25);
        ctrl2 = Offset(p1.dx - bow, p1.dy - dy * 0.25);
      } else {
        ctrl1 = Offset(p0.dx + dx * 0.45, p0.dy);
        ctrl2 = Offset(p1.dx - dx * 0.45, p1.dy);
      }
      path.cubicTo(ctrl1.dx, ctrl1.dy, ctrl2.dx, ctrl2.dy, p1.dx, p1.dy);
      canvas.drawPath(path, paint);

      // Compute midpoint & tangent for arrowhead and label
      final mid = _cubicPoint(p0, ctrl1, ctrl2, p1, 0.52);
      final tan = _cubicPoint(p0, ctrl1, ctrl2, p1, 0.58) - mid;
      final angle = math.atan2(tan.dy, tan.dx);
      const arrowLen = 7.5;
      final arrowPath = Path()
        ..moveTo(mid.dx, mid.dy)
        ..lineTo(
          mid.dx - arrowLen * math.cos(angle - 0.45),
          mid.dy - arrowLen * math.sin(angle - 0.45),
        )
        ..lineTo(
          mid.dx - arrowLen * math.cos(angle + 0.45),
          mid.dy - arrowLen * math.sin(angle + 0.45),
        )
        ..close();
      canvas.drawPath(arrowPath, Paint()..color = color);

      if (edge.label.isNotEmpty) {
        _drawLabelPill(canvas, mid + const Offset(0, -11), edge.label, color);
      }
    }

    // 3. Draw vector nodes (rounded badges with online dot & label)
    for (final node in graph.nodes) {
      final center = positions[node.id];
      if (center == null) continue;
      final selected = node.id == selectedNodeId;
      final accent = _nodeColor(node.kind);

      const boxW = 148.0;
      const boxH = 44.0;
      final rect = RRect.fromRectAndRadius(
        Rect.fromCenter(center: center, width: boxW, height: boxH),
        Radius.circular(node.kind == 'group' ? 14 : 11),
      );

      // Fill & border
      canvas.drawRRect(
        rect,
        Paint()
          ..color = node.kind == 'self'
              ? accent.withValues(alpha: 0.22)
              : tokens.surfaceBgSidebar.withValues(alpha: 0.96),
      );
      canvas.drawRRect(
        rect,
        Paint()
          ..color = selected ? tokens.accentPrimary : accent.withValues(alpha: 0.85)
          ..style = PaintingStyle.stroke
          ..strokeWidth = selected ? 2.4 : 1.3,
      );

      // Live status indicator dot
      final dotCenter = Offset(center.dx - boxW / 2 + 13, center.dy - 6);
      canvas.drawCircle(
        dotCenter,
        4.0,
        Paint()..color = node.online ? tokens.routeDirect : tokens.accentDanger,
      );

      // Primary title
      final titleTp = TextPainter(
        text: TextSpan(
          text: node.label,
          style: TextStyle(
            fontSize: 11.5,
            fontWeight: FontWeight.w700,
            color: tokens.textPrimary,
          ),
        ),
        maxLines: 1,
        ellipsis: '...',
        textDirection: TextDirection.ltr,
      )..layout(maxWidth: boxW - 30);
      titleTp.paint(canvas, Offset(center.dx - boxW / 2 + 23, center.dy - 14));

      // Subtitle
      final subTp = TextPainter(
        text: TextSpan(
          text: node.subtitle,
          style: TextStyle(
            fontSize: 9.8,
            color: tokens.textSecondary,
          ),
        ),
        maxLines: 1,
        ellipsis: '...',
        textDirection: TextDirection.ltr,
      )..layout(maxWidth: boxW - 18);
      subTp.paint(canvas, Offset(center.dx - boxW / 2 + 10, center.dy + 3));
    }
  }

  Offset _cubicPoint(Offset p0, Offset p1, Offset p2, Offset p3, double t) {
    final u = 1 - t;
    final tt = t * t;
    final uu = u * u;
    final uuu = uu * u;
    final ttt = tt * t;
    return Offset(
      uuu * p0.dx + 3 * uu * t * p1.dx + 3 * u * tt * p2.dx + ttt * p3.dx,
      uuu * p0.dy + 3 * uu * t * p1.dy + 3 * u * tt * p2.dy + ttt * p3.dy,
    );
  }

  void _drawLabelPill(Canvas canvas, Offset center, String text, Color accent) {
    final tp = TextPainter(
      text: TextSpan(
        text: text,
        style: TextStyle(
          fontSize: 9.5,
          fontWeight: FontWeight.w600,
          color: accent,
        ),
      ),
      maxLines: 1,
      textDirection: TextDirection.ltr,
    )..layout(maxWidth: 110);

    final rect = RRect.fromRectAndRadius(
      Rect.fromCenter(
        center: center,
        width: tp.width + 10,
        height: tp.height + 4,
      ),
      const Radius.circular(6),
    );
    canvas.drawRRect(rect, Paint()..color = tokens.surfaceBgPrimary.withValues(alpha: 0.92));
    canvas.drawRRect(
      rect,
      Paint()
        ..color = accent.withValues(alpha: 0.45)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.8,
    );
    tp.paint(canvas, Offset(center.dx - tp.width / 2, center.dy - tp.height / 2));
  }

  @override
  bool shouldRepaint(_TopologyVectorPainter oldDelegate) =>
      oldDelegate.graph != graph ||
      oldDelegate.selectedNodeId != selectedNodeId ||
      oldDelegate.tokens != tokens;
}
