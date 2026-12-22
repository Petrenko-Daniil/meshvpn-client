import 'dart:math' as math;

import 'package:flutter/widgets.dart';
import 'package:meshvpn_ui/vpn_client.dart';

/// Crisp vector glyph drawn with [CustomPaint] so the UI works cleanly with
/// `uses-material-design: false` and zero extra packages.
class StatusGlyph extends StatelessWidget {
  const StatusGlyph({
    super.key,
    required this.kind,
    required this.color,
    this.size = 24,
  });

  final VisualStatusKind kind;
  final Color color;
  final double size;

  @override
  Widget build(BuildContext context) {
    return CustomPaint(
      size: Size.square(size),
      painter: _StatusGlyphPainter(kind: kind, color: color),
    );
  }
}

class _StatusGlyphPainter extends CustomPainter {
  const _StatusGlyphPainter({required this.kind, required this.color});

  final VisualStatusKind kind;
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final s = size.shortestSide;
    final center = Offset(size.width / 2, size.height / 2);
    final stroke = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = s * 0.1
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;

    switch (kind) {
      case VisualStatusKind.connected:
        final path = Path()
          ..moveTo(s * 0.24, s * 0.52)
          ..lineTo(s * 0.42, s * 0.70)
          ..lineTo(s * 0.76, s * 0.34);
        canvas.drawPath(path, stroke);

      case VisualStatusKind.connecting:
      case VisualStatusKind.starting:
      case VisualStatusKind.stopping:
        final rect = Rect.fromCircle(center: center, radius: s * 0.30);
        canvas.drawArc(rect, -math.pi * 0.75, math.pi * 1.45, false, stroke);
        final dotPaint = Paint()..color = color;
        const tipAngle = -math.pi * 0.75 + math.pi * 1.45;
        final tip = Offset(
          center.dx + math.cos(tipAngle) * s * 0.30,
          center.dy + math.sin(tipAngle) * s * 0.30,
        );
        canvas.drawCircle(tip, s * 0.055, dotPaint);

      case VisualStatusKind.degraded:
        final tri = Path()
          ..moveTo(s * 0.50, s * 0.19)
          ..lineTo(s * 0.82, s * 0.76)
          ..lineTo(s * 0.18, s * 0.76)
          ..close();
        canvas.drawPath(tri, stroke);
        canvas.drawLine(
          Offset(s * 0.50, s * 0.39),
          Offset(s * 0.50, s * 0.57),
          stroke,
        );
        canvas.drawCircle(
          Offset(s * 0.50, s * 0.67),
          s * 0.04,
          Paint()..color = color,
        );

      case VisualStatusKind.noPath:
        // Two disconnected route endpoints with a diagonal break between them.
        canvas.drawCircle(Offset(s * 0.26, s * 0.50), s * 0.10, stroke);
        canvas.drawCircle(Offset(s * 0.74, s * 0.50), s * 0.10, stroke);
        canvas.drawLine(
          Offset(s * 0.43, s * 0.30),
          Offset(s * 0.57, s * 0.70),
          stroke,
        );

      case VisualStatusKind.error:
        canvas.drawLine(
          Offset(s * 0.30, s * 0.30),
          Offset(s * 0.70, s * 0.70),
          stroke,
        );
        canvas.drawLine(
          Offset(s * 0.70, s * 0.30),
          Offset(s * 0.30, s * 0.70),
          stroke,
        );

      case VisualStatusKind.stale:
        canvas.drawCircle(center, s * 0.31, stroke);
        canvas.drawLine(
          center,
          Offset(s * 0.50, s * 0.33),
          stroke,
        );
        canvas.drawLine(
          center,
          Offset(s * 0.63, s * 0.56),
          stroke,
        );

      case VisualStatusKind.missing:
        final radius = s * 0.31;
        const segments = 6;
        const sweep = (math.pi * 2) / segments;
        for (var i = 0; i < segments; i++) {
          canvas.drawArc(
            Rect.fromCircle(center: center, radius: radius),
            i * sweep + 0.12,
            sweep - 0.34,
            false,
            stroke,
          );
        }
        canvas.drawLine(
          Offset(s * 0.38, s * 0.50),
          Offset(s * 0.62, s * 0.50),
          stroke,
        );

      case VisualStatusKind.stopped:
        canvas.drawCircle(center, s * 0.25, stroke);
        canvas.drawCircle(center, s * 0.08, Paint()..color = color);
    }
  }

  @override
  bool shouldRepaint(covariant _StatusGlyphPainter oldDelegate) {
    return oldDelegate.kind != kind || oldDelegate.color != color;
  }
}

/// Small chevron icon drawn with [CustomPaint] for collapsible headers.
class ChevronGlyph extends StatelessWidget {
  const ChevronGlyph({
    super.key,
    required this.expanded,
    required this.color,
    this.size = 14,
  });

  final bool expanded;
  final Color color;
  final double size;

  @override
  Widget build(BuildContext context) {
    return CustomPaint(
      size: Size.square(size),
      painter: _ChevronPainter(expanded: expanded, color: color),
    );
  }
}

class _ChevronPainter extends CustomPainter {
  const _ChevronPainter({required this.expanded, required this.color});

  final bool expanded;
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final s = size.shortestSide;
    final paint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = s * 0.14
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;

    final path = expanded
        ? (Path()
          ..moveTo(s * 0.22, s * 0.62)
          ..lineTo(s * 0.50, s * 0.34)
          ..lineTo(s * 0.78, s * 0.62))
        : (Path()
          ..moveTo(s * 0.22, s * 0.38)
          ..lineTo(s * 0.50, s * 0.66)
          ..lineTo(s * 0.78, s * 0.38));
    canvas.drawPath(path, paint);
  }

  @override
  bool shouldRepaint(covariant _ChevronPainter oldDelegate) {
    return oldDelegate.expanded != expanded || oldDelegate.color != color;
  }
}

/// Small vector icon drawn with [CustomPaint] for top-level navigation tabs.
class NavGlyph extends StatelessWidget {
  const NavGlyph({
    super.key,
    required this.kind,
    required this.color,
    this.size = 15,
  });

  final NavGlyphKind kind;
  final Color color;
  final double size;

  @override
  Widget build(BuildContext context) {
    return CustomPaint(
      size: Size.square(size),
      painter: _NavGlyphPainter(kind: kind, color: color),
    );
  }
}

enum NavGlyphKind {
  status,
  diagnostics,
  importBundle,
  settings,
}

class _NavGlyphPainter extends CustomPainter {
  const _NavGlyphPainter({required this.kind, required this.color});

  final NavGlyphKind kind;
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final s = size.shortestSide;
    final paint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = s * 0.11
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;

    switch (kind) {
      case NavGlyphKind.status:
        final line = Path()
          ..moveTo(s * 0.12, s * 0.52)
          ..lineTo(s * 0.30, s * 0.52)
          ..lineTo(s * 0.42, s * 0.24)
          ..lineTo(s * 0.58, s * 0.76)
          ..lineTo(s * 0.70, s * 0.52)
          ..lineTo(s * 0.88, s * 0.52);
        canvas.drawPath(line, paint);

      case NavGlyphKind.diagnostics:
        canvas.drawCircle(
          Offset(s * 0.44, s * 0.44),
          s * 0.24,
          paint,
        );
        canvas.drawLine(
          Offset(s * 0.62, s * 0.62),
          Offset(s * 0.82, s * 0.82),
          paint,
        );

      case NavGlyphKind.importBundle:
        final arrow = Path()
          ..moveTo(s * 0.50, s * 0.16)
          ..lineTo(s * 0.50, s * 0.62)
          ..moveTo(s * 0.30, s * 0.44)
          ..lineTo(s * 0.50, s * 0.64)
          ..lineTo(s * 0.70, s * 0.44);
        canvas.drawPath(arrow, paint);
        final tray = Path()
          ..moveTo(s * 0.18, s * 0.62)
          ..lineTo(s * 0.18, s * 0.82)
          ..lineTo(s * 0.82, s * 0.82)
          ..lineTo(s * 0.82, s * 0.62);
        canvas.drawPath(tray, paint);

      case NavGlyphKind.settings:
        final yOffsets = <double>[0.28, 0.50, 0.72];
        final knobX = <double>[0.36, 0.66, 0.46];
        for (var i = 0; i < yOffsets.length; i++) {
          final y = s * yOffsets[i];
          final kx = s * knobX[i];
          canvas.drawLine(Offset(s * 0.16, y), Offset(s * 0.84, y), paint);
          canvas.drawCircle(
            Offset(kx, y),
            s * 0.085,
            Paint()..color = color,
          );
        }
    }
  }

  @override
  bool shouldRepaint(covariant _NavGlyphPainter oldDelegate) {
    return oldDelegate.kind != kind || oldDelegate.color != color;
  }
}
