import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_miuix/miuix.dart';
import 'echo_action_button.dart';

import '../../application/echo_api.dart';
import '../../application/models.dart';
import '../../infrastructure/i18n/lang_pack_store.dart';
import '../../infrastructure/preferences/ui_prefs_store.dart';
import '../theme/echo_theme_tokens.dart';
import 'attachment_bubble.dart';
import 'chat_sidebar.dart';
import 'chat_wallpaper_layer.dart';
import 'echo_glass_surface.dart';
import 'markdown_message_body.dart';
import 'route_badge.dart';
import 'wasm_card_renderer.dart';

/// Modular flagship chat viewport with:
/// - Procedural local wallpaper + floating HyperOS 4 Liquid Glass header & composer
/// - Voice/Video SFrame Call triggers, PQ-MLS Epoch / Typing status, RouteBadge, Crypto Quiz
/// - Floating Pinned Message banner (click to jump, clear button)
/// - Date dividers, grouped bubbles, forwarded tags, reply quotes, WASM interactive cards,
///   offline Markdown code blocks, encrypted attachments with Save As, Edited & Read receipt ticks
/// - Multi-line composer (`Enter` sends / commits edit, `Shift+Enter` newline), native file browse,
///   clipboard PNG paste (`Ctrl+V` / button), WASM `/poll` trigger, and draft auto-save
class ChatStage extends StatelessWidget {
  const ChatStage({
    super.key,
    required this.accountId,
    required this.conversation,
    required this.messages,
    required this.prefs,
    required this.wallpaper,
    required this.tokens,
    required this.strings,
    required this.api,
    required this.scrollController,
    required this.composerController,
    required this.composerFocusNode,
    required this.showJumpToBottom,
    required this.sending,
    required this.showBackButton,
    required this.showDetailPanel,
    required this.replyTarget,
    required this.editingTarget,
    required this.highlightedMsgId,
    required this.onBack,
    required this.onToggleDetailPanel,
    required this.onOpenCryptoQuiz,
    required this.onStartVoiceCall,
    required this.onStartVideoCall,
    required this.onSendOrCommitEdit,
    required this.onPickAndSendFile,
    required this.onPasteClipboardImage,
    required this.enabledMods,
    required this.onInvokeWasmModCommand,
    required this.onComposerChanged,
    required this.onCancelReplyOrEdit,
    required this.onCopyMessage,
    required this.onReplyMessage,
    required this.onEditMessage,
    required this.onForwardMessage,
    required this.onTogglePinMessage,
    required this.onRecallMessage,
    required this.onSaveAttachment,
    required this.onWasmCardAction,
    required this.onJumpToBottom,
    required this.onJumpToMessage,
  });

  final String accountId;
  final ConversationSummary conversation;
  final List<MessageView> messages;
  final UiPreferences prefs;
  final ChatWallpaperKind wallpaper;
  final EchoThemeTokens tokens;
  final EchoStrings strings;
  final EchoApi api;
  final ScrollController scrollController;
  final TextEditingController composerController;
  final FocusNode composerFocusNode;
  final bool showJumpToBottom;
  final bool sending;
  final bool showBackButton;
  final bool showDetailPanel;
  final MessageView? replyTarget;
  final MessageView? editingTarget;
  final String? highlightedMsgId;
  final VoidCallback onBack;
  final VoidCallback onToggleDetailPanel;
  final VoidCallback onOpenCryptoQuiz;
  final VoidCallback onStartVoiceCall;
  final VoidCallback onStartVideoCall;
  final VoidCallback onSendOrCommitEdit;
  final VoidCallback onPickAndSendFile;
  final VoidCallback onPasteClipboardImage;
  final List<WasmModView> enabledMods;
  final void Function(WasmModView mod, String command) onInvokeWasmModCommand;
  final void Function(String text) onComposerChanged;
  final VoidCallback onCancelReplyOrEdit;
  final void Function(String text) onCopyMessage;
  final void Function(MessageView msg) onReplyMessage;
  final void Function(MessageView msg) onEditMessage;
  final void Function(MessageView msg) onForwardMessage;
  final void Function(MessageView msg) onTogglePinMessage;
  final void Function(MessageView msg) onRecallMessage;
  final void Function(MessageView msg) onSaveAttachment;
  final void Function(String msgId, String modId, String actionId) onWasmCardAction;
  final VoidCallback onJumpToBottom;
  final void Function(String msgId) onJumpToMessage;

  String _formatTime(int ms) {
    final dt = DateTime.fromMillisecondsSinceEpoch(ms);
    return '${dt.hour.toString().padLeft(2, '0')}:${dt.minute.toString().padLeft(2, '0')}';
  }

  String _formatDayLabel(int ms) {
    final dt = DateTime.fromMillisecondsSinceEpoch(ms);
    final now = DateTime.now();
    final today = DateTime(now.year, now.month, now.day);
    final msgDay = DateTime(dt.year, dt.month, dt.day);
    final diff = today.difference(msgDay).inDays;
    if (diff == 0) return strings.t('home.dateToday');
    if (diff == 1) return strings.t('home.dateYesterday');
    return '${dt.year}-${dt.month.toString().padLeft(2, '0')}-${dt.day.toString().padLeft(2, '0')}';
  }

  @override
  Widget build(BuildContext context) {
    final pinnedMsg = conversation.pinnedMsgId == null
        ? null
        : messages.where((m) => m.msgId == conversation.pinnedMsgId).firstOrNull;
    final avatarColor = echoMonetAvatarColor(
      conversation.peerId.isNotEmpty ? conversation.peerId : conversation.title,
      tokens.accentPrimary,
    );

    return Stack(
      children: [
        Positioned.fill(
          child: ChatWallpaperLayer(kind: wallpaper, tokens: tokens),
        ),
        Column(
          children: [
            // Floating Liquid Glass Chat Header
            Padding(
              padding: const EdgeInsets.fromLTRB(12, 10, 12, 0),
              child: EchoGlassSurface(
                prefs: prefs,
                tokens: tokens,
                cornerRadius: 16,
                padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                child: Row(
                  children: [
                    if (showBackButton) ...[
                      MiuixIconButton(
                        onPressed: onBack,
                        child: Icon(Icons.arrow_back, size: 18, color: tokens.textPrimary),
                      ),
                      const SizedBox(width: 6),
                    ],
                    Container(
                      width: 34,
                      height: 34,
                      alignment: Alignment.center,
                      decoration: BoxDecoration(shape: BoxShape.circle, color: avatarColor),
                      child: Text(
                        echoAvatarInitials(conversation.title),
                        style: const TextStyle(
                          color: Colors.white,
                          fontWeight: FontWeight.w700,
                          fontSize: 13,
                        ),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            conversation.title,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 14,
                              fontWeight: FontWeight.w700,
                              color: tokens.textPrimary,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            conversation.peerTyping
                                ? strings.t('home.typingLabel')
                                : conversation.isGroup
                                    ? strings.t('home.groupEpochLabel', {
                                        'epoch': conversation.groupEpoch,
                                        'count': conversation.groupMemberCount,
                                      })
                                    : (conversation.peerId.isEmpty
                                        ? conversation.cryptoPolicy.estimateCost().badgeSummary
                                        : '${conversation.peerId} · ${conversation.cryptoPolicy.estimateCost().badgeSummary}'),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 11,
                              color: conversation.peerTyping
                                  ? tokens.accentPrimary
                                  : tokens.textSecondary,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    RouteStatusBadge(status: conversation.routeStatus, tokens: tokens),
                    if (!conversation.id.startsWith('saved-')) ...[
                      const SizedBox(width: 6),
                      Tooltip(
                        message: strings.t('home.callVoiceBtn'),
                        child: MiuixIconButton(
                          onPressed: onStartVoiceCall,
                          child: Icon(Icons.call_outlined, size: 18, color: tokens.textPrimary),
                        ),
                      ),
                      Tooltip(
                        message: strings.t('home.callVideoBtn'),
                        child: MiuixIconButton(
                          onPressed: onStartVideoCall,
                          child: Icon(Icons.videocam_outlined, size: 18, color: tokens.textPrimary),
                        ),
                      ),
                    ],
                    const SizedBox(width: 4),
                    EchoActionButton(
                      label: strings.t('home.cryptoBtn'),
                                                                  onPressed: onOpenCryptoQuiz,
                    ),
                    const SizedBox(width: 6),
                    MiuixIconButton(
                      onPressed: onToggleDetailPanel,
                      child: Icon(
                        showDetailPanel ? Icons.info : Icons.info_outline,
                        size: 18,
                        color: showDetailPanel ? tokens.accentPrimary : tokens.textSecondary,
                      ),
                    ),
                  ],
                ),
              ),
            ),

            // Pinned Message Banner
            if (pinnedMsg != null)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 6, 16, 0),
                child: InkWell(
                  borderRadius: BorderRadius.circular(10),
                  onTap: () => onJumpToMessage(pinnedMsg.msgId),
                  child: Container(
                    padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
                    decoration: BoxDecoration(
                      color: tokens.surfaceBgElevated.withValues(alpha: 0.85),
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(color: tokens.accentPrimary.withValues(alpha: 0.4)),
                    ),
                    child: Row(
                      children: [
                        Container(
                          width: 3,
                          height: 24,
                          decoration: BoxDecoration(
                            color: tokens.accentPrimary,
                            borderRadius: BorderRadius.circular(2),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                strings.t('home.pinnedBanner'),
                                style: TextStyle(
                                  fontSize: 10.5,
                                  fontWeight: FontWeight.w700,
                                  color: tokens.accentPrimary,
                                ),
                              ),
                              Text(
                                pinnedMsg.body,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(fontSize: 12, color: tokens.textPrimary),
                              ),
                            ],
                          ),
                        ),
                        InkWell(
                          onTap: () => onTogglePinMessage(pinnedMsg),
                          child: Icon(Icons.close, size: 15, color: tokens.textSecondary),
                        ),
                      ],
                    ),
                  ),
                ),
              ),

            // Message Stream
            Expanded(
              child: Stack(
                children: [
                  messages.isEmpty
                      ? Center(
                          child: Text(
                            strings.t('home.emptyMessages'),
                            style: TextStyle(color: tokens.textSecondary, fontSize: 13),
                          ),
                        )
                      : ListView.builder(
                          controller: scrollController,
                          padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
                          itemCount: messages.length,
                          itemBuilder: (ctx, idx) {
                            final msg = messages[idx];
                            final prev = idx > 0 ? messages[idx - 1] : null;
                            final curDt = DateTime.fromMillisecondsSinceEpoch(msg.sentAtMs);
                            final prevDt = prev == null
                                ? null
                                : DateTime.fromMillisecondsSinceEpoch(prev.sentAtMs);
                            final showDate = prevDt == null ||
                                curDt.year != prevDt.year ||
                                curDt.month != prevDt.month ||
                                curDt.day != prevDt.day;
                            final grouped = !showDate &&
                                prev != null &&
                                !prev.isSystemAlert &&
                                !msg.isSystemAlert &&
                                prev.senderUid == msg.senderUid &&
                                (msg.sentAtMs - prev.sentAtMs).abs() < 300000;
                            final isHighlighted = msg.msgId == highlightedMsgId;

                            return Column(
                              children: [
                                if (showDate)
                                  Padding(
                                    padding: const EdgeInsets.symmetric(vertical: 10),
                                    child: Container(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 12,
                                        vertical: 4,
                                      ),
                                      decoration: BoxDecoration(
                                        color: tokens.surfaceBgSidebar.withValues(alpha: 0.78),
                                        borderRadius: BorderRadius.circular(12),
                                        border: Border.all(color: tokens.borderSubtle),
                                      ),
                                      child: Text(
                                        _formatDayLabel(msg.sentAtMs),
                                        style: TextStyle(
                                          fontSize: 11,
                                          color: tokens.textSecondary,
                                        ),
                                      ),
                                    ),
                                  ),
                                _buildMessageRow(context, msg, grouped, isHighlighted),
                              ],
                            );
                          },
                        ),
                  if (showJumpToBottom)
                    Positioned(
                      right: 18,
                      bottom: 14,
                      child: EchoActionButton(
                        label: strings.t('home.jumpBottom'),
                                                                        onPressed: onJumpToBottom,
                      ),
                    ),
                ],
              ),
            ),

            // Floating Liquid Glass Composer
            Padding(
              padding: const EdgeInsets.fromLTRB(12, 0, 12, 12),
              child: EchoGlassSurface(
                prefs: prefs,
                tokens: tokens,
                cornerRadius: 16,
                padding: const EdgeInsets.fromLTRB(12, 8, 12, 10),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (editingTarget != null || replyTarget != null)
                      Container(
                        margin: const EdgeInsets.only(bottom: 8),
                        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                        decoration: BoxDecoration(
                          color: tokens.surfaceBgPrimary.withValues(alpha: 0.65),
                          borderRadius: BorderRadius.circular(10),
                          border: Border(
                            left: BorderSide(color: tokens.accentPrimary, width: 3),
                          ),
                        ),
                        child: Row(
                          children: [
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(
                                    editingTarget != null
                                        ? strings.t('home.editingBanner')
                                        : strings.t('home.replyingTo', {
                                            'name': replyTarget!.senderName,
                                          }),
                                    style: TextStyle(
                                      fontSize: 11,
                                      fontWeight: FontWeight.w700,
                                      color: tokens.accentPrimary,
                                    ),
                                  ),
                                  Text(
                                    (editingTarget ?? replyTarget)!.body,
                                    maxLines: 1,
                                    overflow: TextOverflow.ellipsis,
                                    style: TextStyle(
                                      fontSize: 11.5,
                                      color: tokens.textSecondary,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                            InkWell(
                              onTap: onCancelReplyOrEdit,
                              child: Icon(Icons.close, size: 16, color: tokens.textSecondary),
                            ),
                          ],
                        ),
                      ),
                    Row(
                      crossAxisAlignment: CrossAxisAlignment.end,
                      children: [
                        Tooltip(
                          message: '${strings.t('home.pickFileBtn')} (${strings.t('home.attachHintLarge')})',
                          child: MiuixIconButton(
                            onPressed: sending ? null : onPickAndSendFile,
                            child: Icon(
                              Icons.attach_file,
                              size: 18,
                              color: tokens.textSecondary,
                            ),
                          ),
                        ),
                        Tooltip(
                          message: strings.t('home.pasteImageBtn'),
                          child: MiuixIconButton(
                            onPressed: sending ? null : onPasteClipboardImage,
                            child: Icon(
                              Icons.content_paste_go,
                              size: 18,
                              color: tokens.textSecondary,
                            ),
                          ),
                        ),
                        if (enabledMods.isNotEmpty)
                          Tooltip(
                            message: strings.t('home.modMenuTooltip'),
                            child: PopupMenuButton<(WasmModView, String)>(
                              enabled: !sending,
                              color: tokens.surfaceBgElevated,
                              icon: Icon(
                                Icons.extension_outlined,
                                size: 18,
                                color: tokens.textSecondary,
                              ),
                              onSelected: (entry) =>
                                  onInvokeWasmModCommand(entry.$1, entry.$2),
                              itemBuilder: (_) => [
                                for (final mod in enabledMods)
                                  for (final cmd in mod.slashCommands)
                                    PopupMenuItem<(WasmModView, String)>(
                                      value: (mod, cmd),
                                      child: Row(
                                        mainAxisSize: MainAxisSize.min,
                                        children: [
                                          Text(
                                            cmd,
                                            style: TextStyle(
                                              fontFamily: 'monospace',
                                              fontSize: 12,
                                              fontWeight: FontWeight.w700,
                                              color: tokens.accentPrimary,
                                            ),
                                          ),
                                          const SizedBox(width: 8),
                                          Text(
                                            mod.name,
                                            style: TextStyle(
                                              fontSize: 12.5,
                                              color: tokens.textPrimary,
                                            ),
                                          ),
                                        ],
                                      ),
                                    ),
                              ],
                            ),
                          ),
                        const SizedBox(width: 4),
                        Expanded(
                          child: Focus(
                            onKeyEvent: (_, event) {
                              if (event is KeyDownEvent &&
                                  event.logicalKey == LogicalKeyboardKey.enter &&
                                  !HardwareKeyboard.instance.isShiftPressed) {
                                onSendOrCommitEdit();
                                return KeyEventResult.handled;
                              }
                              return KeyEventResult.ignored;
                            },
                            child: MiuixTextField(
                              controller: composerController,
                              focusNode: composerFocusNode,
                              minLines: 1,
                              maxLines: 5,
                              onChanged: onComposerChanged,
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        EchoActionButton(
                          label: editingTarget != null
                              ? strings.t('common.save')
                              : strings.t('common.send'),
                          primary: true,
                                                    onPressed: sending ? null : onSendOrCommitEdit,
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildMessageRow(
    BuildContext context,
    MessageView msg,
    bool grouped,
    bool highlighted,
  ) {
    if (msg.isSystemAlert) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 6),
        child: Center(
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            decoration: BoxDecoration(
              color: tokens.surfaceBgElevated.withValues(alpha: 0.78),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: tokens.accentPqcBadge.withValues(alpha: 0.35)),
            ),
            child: Text(
              msg.body,
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 11.5, color: tokens.textSecondary),
            ),
          ),
        ),
      );
    }

    final isOut = msg.isOutgoing;
    final isPinned = conversation.pinnedMsgId == msg.msgId;
    final radius = BorderRadius.only(
      topLeft: Radius.circular(tokens.bubbleRadiusPx),
      topRight: Radius.circular(tokens.bubbleRadiusPx),
      bottomLeft: Radius.circular(isOut ? tokens.bubbleRadiusPx : 4),
      bottomRight: Radius.circular(isOut ? 4 : tokens.bubbleRadiusPx),
    );

    final metaFg = isOut ? Colors.white.withValues(alpha: 0.72) : tokens.textSecondary;

    return Padding(
      padding: EdgeInsets.only(top: grouped ? 3 : 10),
      child: Row(
        mainAxisAlignment: isOut ? MainAxisAlignment.end : MainAxisAlignment.start,
        crossAxisAlignment: CrossAxisAlignment.end,
        children: [
          Flexible(
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 560),
              child: Container(
                padding: const EdgeInsets.fromLTRB(12, 8, 12, 6),
                decoration: BoxDecoration(
                  color: isOut ? tokens.bubbleOutgoingColor : tokens.bubbleIncomingColor,
                  gradient: isOut ? tokens.bubbleOutgoingGradient : null,
                  borderRadius: radius,
                  border: Border.all(
                    color: highlighted
                        ? tokens.accentPqcBadge
                        : isOut
                            ? Colors.white.withValues(alpha: 0.12)
                            : tokens.borderSubtle,
                    width: highlighted ? 1.8 : 1.0,
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (!isOut && !grouped && conversation.isGroup)
                      Padding(
                        padding: const EdgeInsets.only(bottom: 3),
                        child: Text(
                          msg.senderName,
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w700,
                            color: tokens.accentPrimary,
                          ),
                        ),
                      ),
                    if (msg.forwardedFrom != null && msg.forwardedFrom!.isNotEmpty)
                      Padding(
                        padding: const EdgeInsets.only(bottom: 4),
                        child: Text(
                          strings.t('home.forwardedTag', {'from': msg.forwardedFrom!}),
                          style: TextStyle(
                            fontSize: 10.5,
                            fontStyle: FontStyle.italic,
                            color: metaFg,
                          ),
                        ),
                      ),
                    if (msg.replyToPreview != null && msg.replyToPreview!.isNotEmpty)
                      Container(
                        margin: const EdgeInsets.only(bottom: 6),
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                        decoration: BoxDecoration(
                          color: Colors.black.withValues(alpha: isOut ? 0.2 : 0.12),
                          borderRadius: BorderRadius.circular(8),
                          border: Border(
                            left: BorderSide(
                              color: isOut ? Colors.white70 : tokens.accentPrimary,
                              width: 2.5,
                            ),
                          ),
                        ),
                        child: Text(
                          msg.replyToPreview!,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(fontSize: 11.5, color: metaFg),
                        ),
                      ),
                    if (msg.attachmentRef != null) ...[
                      AttachmentBubble(
                        accountId: accountId,
                        message: msg,
                        api: api,
                        tokens: tokens,
                        saveLabel: strings.t('home.exportFileBtn'),
                        onSaveAs: () => onSaveAttachment(msg),
                      ),
                      const SizedBox(height: 6),
                    ],
                    if (msg.wasmCardJson != null && msg.wasmCardJson!.isNotEmpty)
                      WasmCardRenderer(
                        rawJson: msg.wasmCardJson!,
                        api: api,
                        accountId: accountId,
                        onAction: (actionId) => onWasmCardAction(
                          msg.msgId,
                          msg.wasmModId ?? 'org.echo.mod.poll',
                          actionId,
                        ),
                      )
                    else
                      MarkdownMessageBody(
                        text: msg.body,
                        isOutgoing: isOut,
                        tokens: tokens,
                        copyCodeLabel: strings.t('home.codeCopy'),
                        onCodeCopied: onCopyMessage,
                      ),
                    const SizedBox(height: 4),
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        if (msg.editedAtMs != null) ...[
                          Text(
                            strings.t('home.editedTag'),
                            style: TextStyle(fontSize: 10, color: metaFg),
                          ),
                          const SizedBox(width: 6),
                        ],
                        if (msg.expiresAtMs != null) ...[
                          Text(
                            '[${strings.t('home.ttlTag')}]',
                            style: TextStyle(fontSize: 10, color: metaFg),
                          ),
                          const SizedBox(width: 6),
                        ],
                        if (msg.relayPath.length >= 3) ...[
                          Text(
                            strings.t('home.groupRelayHopTag', {
                              'hops': msg.relayPath.length - 1,
                            }),
                            style: TextStyle(fontSize: 10, color: metaFg),
                          ),
                          const SizedBox(width: 6),
                        ],
                        Text(
                          _formatTime(msg.sentAtMs),
                          style: TextStyle(fontSize: 10, color: metaFg),
                        ),
                        if (isOut) ...[
                          const SizedBox(width: 6),
                          Text(
                            msg.readAtMs != null
                                ? strings.t('home.readTag')
                                : msg.deliveredAtMs != null
                                    ? strings.t('home.deliveredTag')
                                    : strings.t('home.sentTag'),
                            style: TextStyle(
                              fontSize: 10,
                              fontWeight: FontWeight.w600,
                              color: msg.readAtMs != null
                                  ? tokens.accentPqcBadge
                                  : msg.deliveredAtMs != null
                                      ? tokens.accentPrimary
                                      : metaFg,
                            ),
                          ),
                        ],
                        const SizedBox(width: 4),
                        PopupMenuButton<String>(
                          padding: EdgeInsets.zero,
                          iconSize: 14,
                          color: tokens.surfaceBgElevated,
                          icon: Icon(Icons.more_horiz, size: 14, color: metaFg),
                          onSelected: (action) {
                            switch (action) {
                              case 'copy':
                                onCopyMessage(msg.body);
                              case 'reply':
                                onReplyMessage(msg);
                              case 'edit':
                                onEditMessage(msg);
                              case 'forward':
                                onForwardMessage(msg);
                              case 'pin':
                                onTogglePinMessage(msg);
                              case 'recall':
                                onRecallMessage(msg);
                            }
                          },
                          itemBuilder: (_) => [
                            PopupMenuItem(value: 'copy', child: Text(strings.t('home.msgCopy'))),
                            PopupMenuItem(value: 'reply', child: Text(strings.t('home.msgReply'))),
                            if (isOut && msg.wasmCardJson == null)
                              PopupMenuItem(value: 'edit', child: Text(strings.t('home.msgEdit'))),
                            PopupMenuItem(
                              value: 'forward',
                              child: Text(strings.t('home.msgForward')),
                            ),
                            PopupMenuItem(
                              value: 'pin',
                              child: Text(
                                isPinned ? strings.t('home.msgUnpin') : strings.t('home.msgPin'),
                              ),
                            ),
                            PopupMenuItem(
                              value: 'recall',
                              child: Text(
                                strings.t('home.msgRecall'),
                                style: TextStyle(color: tokens.accentDanger),
                              ),
                            ),
                          ],
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
