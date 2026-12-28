import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_miuix/miuix.dart';

import '../theme/echo_theme_tokens.dart';

/// Pure offline Markdown renderer for chat bubbles (`zero external network requests`).
///
/// Supports:
/// - Fenced code blocks (` ```lang ... ``` `) with monospace surface & one-click copy
/// - Inline code (`` `code` ``)
/// - Bold (`**text**`), italic (`*text*`), bullet lists (`- item` / `* item`)
/// - Highlighted display-only URLs (never auto-fetched)
class MarkdownMessageBody extends StatelessWidget {
  const MarkdownMessageBody({
    super.key,
    required this.text,
    required this.isOutgoing,
    required this.tokens,
    required this.copyCodeLabel,
    this.onCopied,
    this.onCodeCopied,
  });

  final String text;
  final bool isOutgoing;
  final EchoThemeTokens tokens;
  final String copyCodeLabel;
  final VoidCallback? onCopied;
  final ValueChanged<String>? onCodeCopied;

  @override
  Widget build(BuildContext context) {
    final blocks = _parseBlocks(text);
    final baseColor = isOutgoing ? Colors.white : tokens.textPrimary;

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        for (var i = 0; i < blocks.length; i++) ...[
          if (i > 0) const SizedBox(height: 6),
          if (blocks[i].isCode)
            _buildCodeBlock(blocks[i].lang, blocks[i].content)
          else
            _buildParagraphBlock(blocks[i].content, baseColor),
        ],
      ],
    );
  }

  Widget _buildCodeBlock(String lang, String code) {
    final codeBg = isOutgoing
        ? Colors.black.withValues(alpha: 0.28)
        : tokens.surfaceBgPrimary.withValues(alpha: 0.92);
    final border = isOutgoing ? Colors.white.withValues(alpha: 0.20) : tokens.borderSubtle;
    final headerColor = isOutgoing ? Colors.white.withValues(alpha: 0.78) : tokens.textSecondary;
    final textColor = isOutgoing ? Colors.white : tokens.textPrimary;

    return Container(
      width: double.infinity,
      decoration: BoxDecoration(
        color: codeBg,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(10, 6, 6, 4),
            child: Row(
              children: [
                Expanded(
                  child: MiuixText(
                    lang.isEmpty ? 'code' : lang,
                    style: TextStyle(
                      fontSize: 11,
                      fontFamily: 'monospace',
                      color: headerColor,
                    ),
                  ),
                ),
                GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTap: () {
                    if (onCodeCopied != null) {
                      onCodeCopied!(code);
                    } else {
                      Clipboard.setData(ClipboardData(text: code));
                      onCopied?.call();
                    }
                  },
                  child: Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                    child: MiuixText(
                      copyCodeLabel,
                      style: TextStyle(
                        fontSize: 11,
                        fontWeight: FontWeight.w600,
                        color: isOutgoing ? Colors.white : tokens.accentPrimary,
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
          Divider(height: 1, color: border),
          SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            padding: const EdgeInsets.all(10),
            child: SelectableText(
              code,
              style: TextStyle(
                fontFamily: 'monospace',
                fontSize: 12.5,
                height: 1.45,
                color: textColor,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildParagraphBlock(String paragraph, Color baseColor) {
    final lines = paragraph.split('\n');
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        for (var i = 0; i < lines.length; i++) ...[
          if (i > 0) const SizedBox(height: 2),
          _buildInlineLine(lines[i], baseColor),
        ],
      ],
    );
  }

  Widget _buildInlineLine(String line, Color baseColor) {
    final trimmed = line.trimLeft();
    final isBullet = trimmed.startsWith('- ') || trimmed.startsWith('* ');
    final content = isBullet ? trimmed.substring(2) : line;
    final spans = _parseInlineSpans(content, baseColor);

    if (!isBullet) {
      return SelectableText.rich(
        TextSpan(children: spans),
        style: TextStyle(color: baseColor, fontSize: 14, height: 1.42),
      );
    }

    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        Padding(
          padding: const EdgeInsets.only(right: 6, top: 1),
          child: MiuixText(
            '·',
            style: TextStyle(color: baseColor, fontWeight: FontWeight.w700, fontSize: 14),
          ),
        ),
        Flexible(
          child: SelectableText.rich(
            TextSpan(children: spans),
            style: TextStyle(color: baseColor, fontSize: 14, height: 1.42),
          ),
        ),
      ],
    );
  }

  List<InlineSpan> _parseInlineSpans(String input, Color baseColor) {
    final pattern = RegExp(
      r'(`[^`]+`|\*\*[^*]+\*\*|\*[^*\n]+\*|https?://[^\s]+)',
    );
    final spans = <InlineSpan>[];
    var cursor = 0;

    for (final match in pattern.allMatches(input)) {
      if (match.start > cursor) {
        spans.add(TextSpan(text: input.substring(cursor, match.start)));
      }
      final token = match.group(0)!;
      if (token.startsWith('`') && token.endsWith('`') && token.length >= 2) {
        spans.add(
          TextSpan(
            text: ' ${token.substring(1, token.length - 1)} ',
            style: TextStyle(
              fontFamily: 'monospace',
              fontSize: 12.5,
              backgroundColor: isOutgoing
                  ? Colors.black.withValues(alpha: 0.25)
                  : tokens.surfaceBgPrimary.withValues(alpha: 0.85),
              color: baseColor,
            ),
          ),
        );
      } else if (token.startsWith('**') && token.endsWith('**') && token.length >= 4) {
        spans.add(
          TextSpan(
            text: token.substring(2, token.length - 2),
            style: const TextStyle(fontWeight: FontWeight.w700),
          ),
        );
      } else if (token.startsWith('*') && token.endsWith('*') && token.length >= 2) {
        spans.add(
          TextSpan(
            text: token.substring(1, token.length - 1),
            style: const TextStyle(fontStyle: FontStyle.italic),
          ),
        );
      } else {
        spans.add(
          TextSpan(
            text: token,
            style: TextStyle(
              color: isOutgoing ? Colors.white : tokens.accentPrimary,
              decoration: TextDecoration.underline,
            ),
          ),
        );
      }
      cursor = match.end;
    }

    if (cursor < input.length) {
      spans.add(TextSpan(text: input.substring(cursor)));
    }
    if (spans.isEmpty) {
      spans.add(TextSpan(text: input));
    }
    return spans;
  }

  static List<_MdBlock> _parseBlocks(String raw) {
    final blocks = <_MdBlock>[];
    final fence = RegExp(r'```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```');
    var cursor = 0;

    for (final match in fence.allMatches(raw)) {
      if (match.start > cursor) {
        final before = raw.substring(cursor, match.start).trim();
        if (before.isNotEmpty) {
          blocks.add(_MdBlock(isCode: false, lang: '', content: before));
        }
      }
      blocks.add(
        _MdBlock(
          isCode: true,
          lang: match.group(1) ?? '',
          content: (match.group(2) ?? '').trimRight(),
        ),
      );
      cursor = match.end;
    }

    if (cursor < raw.length) {
      final tail = raw.substring(cursor).trim();
      if (tail.isNotEmpty) {
        blocks.add(_MdBlock(isCode: false, lang: '', content: tail));
      }
    }
    if (blocks.isEmpty) {
      blocks.add(_MdBlock(isCode: false, lang: '', content: raw));
    }
    return blocks;
  }
}

class _MdBlock {
  const _MdBlock({
    required this.isCode,
    required this.lang,
    required this.content,
  });

  final bool isCode;
  final String lang;
  final String content;
}
