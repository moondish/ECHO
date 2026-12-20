import 'package:flutter/material.dart';

import '../../infrastructure/platform/window_controls.dart';
import '../theme/echo_theme_tokens.dart';

/// Compact frameless window controls (Minimize / Maximize-Restore / Close) for Linux desktop.
class EchoWindowControlsRow extends StatefulWidget {
  const EchoWindowControlsRow({super.key, required this.tokens});

  final EchoThemeTokens tokens;

  @override
  State<EchoWindowControlsRow> createState() => _EchoWindowControlsRowState();
}

class _EchoWindowControlsRowState extends State<EchoWindowControlsRow> {
  bool _maximized = false;

  @override
  void initState() {
    super.initState();
    _syncMaximized();
  }

  Future<void> _syncMaximized() async {
    final max = await EchoWindowControls.isMaximized();
    if (mounted && max != _maximized) {
      setState(() => _maximized = max);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (!EchoWindowControls.isSupported) return const SizedBox.shrink();

    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        _WinCtrlButton(
          icon: Icons.remove,
          tooltip: '最小化',
          fg: widget.tokens.textSecondary,
          hoverBg: widget.tokens.surfaceBgElevated,
          onTap: EchoWindowControls.minimize,
        ),
        _WinCtrlButton(
          icon: _maximized ? Icons.filter_none : Icons.crop_square_outlined,
          iconSize: _maximized ? 13 : 14,
          tooltip: _maximized ? '还原窗口' : '最大化',
          fg: widget.tokens.textSecondary,
          hoverBg: widget.tokens.surfaceBgElevated,
          onTap: () async {
            final next = await EchoWindowControls.toggleMaximize();
            if (mounted) setState(() => _maximized = next);
          },
        ),
        _WinCtrlButton(
          icon: Icons.close,
          tooltip: '关闭',
          fg: widget.tokens.textSecondary,
          hoverFg: Colors.white,
          hoverBg: widget.tokens.accentDanger,
          onTap: EchoWindowControls.close,
        ),
      ],
    );
  }
}

/// Sleek frameless desktop title strip with drag-to-move, double-click maximize, and window controls.
class EchoFramelessTitleBar extends StatelessWidget {
  const EchoFramelessTitleBar({
    super.key,
    required this.tokens,
    required this.title,
    this.trailing,
  });

  final EchoThemeTokens tokens;
  final String title;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    if (!EchoWindowControls.isSupported) return const SizedBox.shrink();

    return Container(
      height: 32,
      decoration: BoxDecoration(
        color: tokens.surfaceBgPrimary,
        border: Border(bottom: BorderSide(color: tokens.borderSubtle, width: 0.7)),
      ),
      child: Row(
        children: [
          Expanded(
            child: GestureDetector(
              behavior: HitTestBehavior.opaque,
              onPanStart: (_) => EchoWindowControls.startDrag(),
              onDoubleTap: EchoWindowControls.toggleMaximize,
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 12),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: Text(
                    title,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 11.5,
                      fontWeight: FontWeight.w600,
                      color: tokens.textSecondary,
                    ),
                  ),
                ),
              ),
            ),
          ),
          if (trailing != null) ...[
            trailing!,
            const SizedBox(width: 6),
          ],
          EchoWindowControlsRow(tokens: tokens),
        ],
      ),
    );
  }
}

class _WinCtrlButton extends StatefulWidget {
  const _WinCtrlButton({
    required this.icon,
    required this.tooltip,
    required this.fg,
    required this.hoverBg,
    required this.onTap,
    this.hoverFg,
    this.iconSize = 15,
  });

  final IconData icon;
  final String tooltip;
  final Color fg;
  final Color? hoverFg;
  final Color hoverBg;
  final VoidCallback onTap;
  final double iconSize;

  @override
  State<_WinCtrlButton> createState() => _WinCtrlButtonState();
}

class _WinCtrlButtonState extends State<_WinCtrlButton> {
  bool _hovered = false;

  @override
  Widget build(BuildContext context) {
    return Tooltip(
      message: widget.tooltip,
      child: MouseRegion(
        onEnter: (_) => setState(() => _hovered = true),
        onExit: (_) => setState(() => _hovered = false),
        child: GestureDetector(
          behavior: HitTestBehavior.opaque,
          onTap: widget.onTap,
          child: Container(
            width: 36,
            height: 32,
            alignment: Alignment.center,
            color: _hovered ? widget.hoverBg : Colors.transparent,
            child: Icon(
              widget.icon,
              size: widget.iconSize,
              color: _hovered ? (widget.hoverFg ?? widget.fg) : widget.fg,
            ),
          ),
        ),
      ),
    );
  }
}
