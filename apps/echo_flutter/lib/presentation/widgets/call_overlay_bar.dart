import 'dart:async';

import 'package:flutter/material.dart';

import '../../application/models.dart';
import '../../infrastructure/i18n/lang_pack_store.dart';
import '../../infrastructure/preferences/ui_prefs_store.dart';
import '../theme/echo_theme_tokens.dart';
import 'echo_action_button.dart';
import 'echo_glass_surface.dart';

/// Floating HyperOS 4 Liquid Glass bar for active or ringing SFrame E2EE calls (`echo-av`).
/// Pure plain-text UI (zero emojis), displaying live duration, 4-word SAS verification,
/// codec profile, verified SFrame packet counter, and call controls.
class CallOverlayBar extends StatefulWidget {
  const CallOverlayBar({
    super.key,
    required this.call,
    required this.prefs,
    required this.tokens,
    required this.strings,
    required this.onAnswer,
    required this.onHangup,
    this.onRotateKey,
  });

  final ActiveCallView call;
  final UiPreferences prefs;
  final EchoThemeTokens tokens;
  final EchoStrings strings;
  final VoidCallback onAnswer;
  final VoidCallback onHangup;
  final VoidCallback? onRotateKey;

  @override
  State<CallOverlayBar> createState() => _CallOverlayBarState();
}

class _CallOverlayBarState extends State<CallOverlayBar> {
  Timer? _tick;
  bool _micMuted = false;
  bool _speakerOn = true;

  @override
  void initState() {
    super.initState();
    _tick = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _tick?.cancel();
    super.dispose();
  }

  String _formatElapsed() {
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final secs = ((nowMs - widget.call.startedAtMs) ~/ 1000).clamp(0, 86400);
    final mm = (secs ~/ 60).toString().padLeft(2, '0');
    final ss = (secs % 60).toString().padLeft(2, '0');
    return '$mm:$ss';
  }

  @override
  Widget build(BuildContext context) {
    final s = widget.strings;
    final c = widget.call;
    final statusText = switch (c.state) {
      'ringing_in' => s.t('home.callRingingIn', {'peer': c.peerId}),
      'ringing_out' => s.t('home.callRingingOut', {'peer': c.peerId}),
      _ => '${s.t('home.callActive', {'peer': c.peerId})} (${_formatElapsed()})',
    };

    return Padding(
      padding: const EdgeInsets.fromLTRB(12, 8, 12, 4),
      child: EchoGlassSurface(
        prefs: widget.prefs,
        tokens: widget.tokens,
        cornerRadius: 14,
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        child: Row(
          children: [
            Container(
              width: 10,
              height: 10,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: c.state == 'active'
                    ? widget.tokens.routeDirect
                    : widget.tokens.accentPrimary,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    statusText,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 13,
                      fontWeight: FontWeight.w700,
                      color: widget.tokens.textPrimary,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    '${s.t('home.callSasLabel', {'words': (c.sasWords6.isNotEmpty ? c.sasWords6 : c.sasWords).join(' · ')})}   |   '
                    'E#${c.keyEpoch}   |   '
                    '${s.t('home.callCodecMeta', {'audio': c.audioCodec.toUpperCase(), 'video': c.videoEnabled ? c.videoCodec.toUpperCase() : 'AUDIO', 'frames': c.sframeFramesVerified})}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontSize: 11,
                      fontFamily: 'monospace',
                      color: widget.tokens.textSecondary,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 10),
            if (c.state == 'ringing_in') ...[
              EchoActionButton(
                label: s.t('home.callAnswer'),
                primary: true,
                                onPressed: widget.onAnswer,
              ),
              const SizedBox(width: 6),
            ] else ...[
              EchoActionButton(
                label: _micMuted ? s.t('home.callUnmuteMic') : s.t('home.callMuteMic'),
                                                onPressed: () => setState(() => _micMuted = !_micMuted),
              ),
              const SizedBox(width: 6),
              EchoActionButton(
                label: _speakerOn ? s.t('home.callSpeakerOn') : s.t('home.callSpeakerOff'),
                                                onPressed: () => setState(() => _speakerOn = !_speakerOn),
              ),
              const SizedBox(width: 6),
              if (widget.onRotateKey != null) ...[
                EchoActionButton(
                  label: s.t('home.callRekey'),
                  onPressed: widget.onRotateKey!,
                ),
                const SizedBox(width: 6),
              ],
            ],
            EchoActionButton(
              label: s.t('home.callHangup'),
              danger: true,
                            onPressed: widget.onHangup,
            ),
          ],
        ),
      ),
    );
  }
}
