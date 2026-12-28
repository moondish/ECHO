import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'echo_action_button.dart';

import '../../application/echo_api.dart';
import '../../application/models.dart';
import '../theme/echo_theme_tokens.dart';

/// Decodes and renders an encrypted local attachment from `EncryptedChunkStore`
/// via raw bytes (`EchoApi.readDecryptedChunk`, zero Base64).
///
/// Images render inline with click-to-preview lightbox; generic files render as a crisp file card.
class AttachmentBubble extends StatefulWidget {
  const AttachmentBubble({
    super.key,
    required this.accountId,
    required this.message,
    required this.api,
    required this.tokens,
    this.compact = false,
    this.saveLabel,
    this.onSaveAs,
  });

  final String accountId;
  final MessageView message;
  final EchoApi api;
  final EchoThemeTokens tokens;
  final bool compact;
  final String? saveLabel;
  final VoidCallback? onSaveAs;

  @override
  State<AttachmentBubble> createState() => _AttachmentBubbleState();
}

class _AttachmentBubbleState extends State<AttachmentBubble> {
  static const int _maxCachedImages = 48;
  static final Map<String, Uint8List> _lruChunkCache = <String, Uint8List>{};

  Future<Uint8List>? _bytesFuture;

  static Future<Uint8List> _loadCachedChunk(
    EchoApi api,
    String accountId,
    String chunkRef,
  ) async {
    final key = '$accountId::$chunkRef';
    final hit = _lruChunkCache.remove(key);
    if (hit != null) {
      _lruChunkCache[key] = hit;
      return hit;
    }
    final bytes = await api.readDecryptedChunk(accountId, chunkRef);
    if (bytes.isNotEmpty) {
      _lruChunkCache[key] = bytes;
      if (_lruChunkCache.length > _maxCachedImages) {
        _lruChunkCache.remove(_lruChunkCache.keys.first);
      }
    }
    return bytes;
  }

  @override
  void initState() {
    super.initState();
    _loadIfImage();
  }

  @override
  void didUpdateWidget(covariant AttachmentBubble oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.message.attachmentRef != widget.message.attachmentRef) {
      _loadIfImage();
    }
  }

  void _loadIfImage() {
    if (widget.message.isImageAttachment && widget.message.attachmentRef != null) {
      _bytesFuture = _loadCachedChunk(
        widget.api,
        widget.accountId,
        widget.message.attachmentRef!,
      );
    } else {
      _bytesFuture = null;
    }
  }

  String _formatSize(int? bytes) {
    if (bytes == null || bytes <= 0) return '';
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KiB';
    return '${(bytes / (1024 * 1024)).toStringAsFixed(2)} MiB';
  }

  void _openLightbox(BuildContext context, Uint8List data) {
    showDialog<void>(
      context: context,
      builder: (ctx) => Dialog(
        backgroundColor: widget.tokens.surfaceBgSidebar,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 780, maxHeight: 620),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 10, 8, 8),
                child: Row(
                  children: [
                    Expanded(
                      child: MiuixText(
                        widget.message.attachmentName ?? 'Image',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontWeight: FontWeight.w600,
                          color: widget.tokens.textPrimary,
                        ),
                      ),
                    ),
                    if (widget.onSaveAs != null) ...[
                      EchoActionButton(
                        label: widget.saveLabel ?? 'Save As',
                                                                        onPressed: () {
                          Navigator.of(ctx).pop();
                          widget.onSaveAs?.call();
                        },
                      ),
                      const SizedBox(width: 8),
                    ],
                    MiuixIconButton(
                      onPressed: () => Navigator.of(ctx).pop(),
                      child: Icon(Icons.close, color: widget.tokens.textSecondary),
                    ),
                  ],
                ),
              ),
              Flexible(
                child: InteractiveViewer(
                  child: Image.memory(data, fit: BoxFit.contain),
                ),
              ),
              const SizedBox(height: 12),
            ],
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final msg = widget.message;
    if (msg.isImageAttachment && _bytesFuture != null) {
      return FutureBuilder<Uint8List>(
        future: _bytesFuture,
        builder: (ctx, snap) {
          final data = snap.data;
          if (data == null || data.isEmpty) {
            return Container(
              height: widget.compact ? 84 : 140,
              alignment: Alignment.center,
              decoration: BoxDecoration(
                color: widget.tokens.surfaceBgPrimary.withValues(alpha: 0.5),
                borderRadius: BorderRadius.circular(10),
              ),
              child: const SizedBox(
                width: 80,
                child: MiuixLinearProgressIndicator(),
              ),
            );
          }
          return GestureDetector(
            onTap: () => _openLightbox(context, data),
            child: ClipRRect(
              borderRadius: BorderRadius.circular(10),
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  maxHeight: widget.compact ? 110 : 240,
                  maxWidth: widget.compact ? 240 : 340,
                ),
                child: Image.memory(
                  data,
                  fit: BoxFit.cover,
                  cacheWidth: widget.compact ? 480 : 680,
                  gaplessPlayback: true,
                  errorBuilder: (_, _, _) => _buildFileCard(msg),
                ),
              ),
            ),
          );
        },
      );
    }
    return _buildFileCard(msg);
  }

  Widget _buildFileCard(MessageView msg) {
    final fg = msg.isOutgoing && !widget.compact ? Colors.white : widget.tokens.textPrimary;
    final sub = msg.isOutgoing && !widget.compact
        ? Colors.white.withValues(alpha: 0.78)
        : widget.tokens.textSecondary;
    final bg = msg.isOutgoing && !widget.compact
        ? Colors.black.withValues(alpha: 0.22)
        : widget.tokens.surfaceBgPrimary.withValues(alpha: 0.8);

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(
          color: msg.isOutgoing && !widget.compact
              ? Colors.white.withValues(alpha: 0.22)
              : widget.tokens.borderSubtle,
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            msg.isImageAttachment ? Icons.image_outlined : Icons.insert_drive_file_outlined,
            size: 20,
            color: fg,
          ),
          const SizedBox(width: 8),
          Flexible(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                MiuixText(
                  msg.attachmentName ?? 'attachment.bin',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600, color: fg),
                ),
                MiuixText(
                  '${_formatSize(msg.attachmentSize)} · ${msg.attachmentMime ?? "application/octet-stream"}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 11, color: sub),
                ),
              ],
            ),
          ),
          if (widget.onSaveAs != null) ...[
            const SizedBox(width: 8),
            InkWell(
              borderRadius: BorderRadius.circular(6),
              onTap: widget.onSaveAs,
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 4),
                child: Text(
                  widget.saveLabel ?? 'Save As',
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: msg.isOutgoing && !widget.compact
                        ? Colors.white
                        : widget.tokens.accentPrimary,
                  ),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}
