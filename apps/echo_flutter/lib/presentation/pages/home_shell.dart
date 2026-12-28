import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_miuix/miuix.dart';
import '../widgets/echo_action_button.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../application/models.dart';
import '../../application/providers.dart';
import '../../infrastructure/i18n/lang_pack_store.dart';
import '../../infrastructure/platform/desktop_utils.dart';
import '../theme/echo_theme_tokens.dart';
import '../widgets/call_overlay_bar.dart';
import '../widgets/chat_sidebar.dart';
import '../widgets/chat_stage.dart';
import '../widgets/crypto_quiz_sheet.dart';
import '../widgets/detail_panel.dart';
import '../widgets/echo_glass_surface.dart';
import '../widgets/global_search_dialog.dart';
import '../widgets/window_controls_bar.dart';
import 'auth_page.dart';
import 'devices_page.dart';
import 'settings_page.dart';
import 'topology_settings_page.dart';
import 'wasm_mods_page.dart';

class _ShortcutGlobalSearchIntent extends Intent {
  const _ShortcutGlobalSearchIntent();
}

class _ShortcutNewChatIntent extends Intent {
  const _ShortcutNewChatIntent();
}

class _ShortcutSettingsIntent extends Intent {
  const _ShortcutSettingsIntent();
}

class _ShortcutPasteImageIntent extends Intent {
  const _ShortcutPasteImageIntent();
}

class _ShortcutEscapeIntent extends Intent {
  const _ShortcutEscapeIntent();
}

/// Modular flagship ECHO desktop/mobile shell orchestrating:
/// - Real-time `echo-server` `MailboxWait` push synchronization & native desktop notifications
/// - Multi-account switching, folder filters, auto-saved drafts, read receipts & typing indicators
/// - Encrypted chunked attachments (up to 32 MiB), native file picker, clipboard PNG paste & Save As
/// - Bidirectional edit/recall, message forwarding, pinned message banner, offline Markdown
/// - PQ-MLS group management, SFrame E2EE voice/video call bar, WASM sandbox mods & idle auto-lock
class HomeShell extends ConsumerStatefulWidget {
  const HomeShell({super.key});

  @override
  ConsumerState<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends ConsumerState<HomeShell> {
  final _composerCtrl = TextEditingController();
  final _composerFocus = FocusNode();
  final _sidebarFilterCtrl = TextEditingController();
  final _scrollCtrl = ScrollController();

  bool _showDetailPanel = true;
  bool _sending = false;
  bool _showJumpToBottom = false;
  bool _syncLoopRunning = false;
  bool _disposed = false;

  MessageView? _replyTarget;
  MessageView? _editingTarget;
  String? _highlightedMsgId;
  String? _loadedDraftConvId;

  String? _toastText;
  bool _toastIsError = false;
  Timer? _toastTimer;
  Timer? _draftTimer;
  Timer? _healthTimer;
  Timer? _idleLockTimer;
  DateTime _lastUserActivity = DateTime.now();
  DateTime _lastTypingSent = DateTime.fromMillisecondsSinceEpoch(0);
  int _lastKnownUnreadTotal = 0;

  @override
  void initState() {
    super.initState();
    _sidebarFilterCtrl.addListener(() {
      if (mounted) setState(() {});
    });
    _scrollCtrl.addListener(_handleScroll);

    _startPushSyncLoop();
    _healthTimer = Timer.periodic(const Duration(seconds: 15), (_) {
      if (!mounted) return;
      final acc = ref.read(activeAccountIdProvider);
      if (acc != null && acc.isNotEmpty) {
        ref.invalidate(nodeHealthProvider);
        ref.invalidate(conversationsProvider);
      }
    });
    _idleLockTimer = Timer.periodic(const Duration(seconds: 15), (_) {
      _checkIdleAutoLock();
    });
  }

  @override
  void dispose() {
    _disposed = true;
    _toastTimer?.cancel();
    _draftTimer?.cancel();
    _healthTimer?.cancel();
    _idleLockTimer?.cancel();
    _composerCtrl.dispose();
    _composerFocus.dispose();
    _sidebarFilterCtrl.dispose();
    _scrollCtrl.dispose();
    super.dispose();
  }

  void _touchActivity() {
    _lastUserActivity = DateTime.now();
  }

  Future<void> _checkIdleAutoLock() async {
    if (!mounted) return;
    final mins = ref.read(uiPrefsProvider).autoLockMinutes;
    if (mins <= 0) return;
    final acc = ref.read(activeAccountIdProvider);
    if (acc == null || acc.isEmpty) return;
    if (DateTime.now().difference(_lastUserActivity).inMinutes >= mins) {
      await ref.read(echoApiProvider).logoutAccount(acc);
      if (!mounted) return;
      ref.read(activeAccountIdProvider.notifier).state = null;
      ref.read(selectedConversationIdProvider.notifier).state = null;
      ref.invalidate(accountsProvider);
    }
  }

  void _handleScroll() {
    if (!_scrollCtrl.hasClients) return;
    final dist = _scrollCtrl.position.maxScrollExtent - _scrollCtrl.position.pixels;
    final shouldShow = dist > 180;
    if (shouldShow != _showJumpToBottom && mounted) {
      setState(() => _showJumpToBottom = shouldShow);
    }
  }

  void _scrollToBottom({bool animated = true}) {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || !_scrollCtrl.hasClients) return;
      final target = _scrollCtrl.position.maxScrollExtent;
      if (animated) {
        _scrollCtrl.animateTo(
          target,
          duration: const Duration(milliseconds: 220),
          curve: Curves.easeOutCubic,
        );
      } else {
        _scrollCtrl.jumpTo(target);
      }
    });
  }

  void _showToast(String msg, {bool isError = false}) {
    _toastTimer?.cancel();
    if (!mounted) return;
    setState(() {
      _toastText = msg;
      _toastIsError = isError;
    });
    _toastTimer = Timer(const Duration(seconds: 3), () {
      if (mounted) setState(() => _toastText = null);
    });
  }

  Future<void> _startPushSyncLoop() async {
    if (_syncLoopRunning) return;
    _syncLoopRunning = true;
    while (!_disposed && mounted) {
      final accountId = ref.read(activeAccountIdProvider);
      if (accountId == null || accountId.isEmpty) {
        await Future<void>.delayed(const Duration(milliseconds: 500));
        continue;
      }
      try {
        final imported =
            await ref.read(echoApiProvider).waitSyncMessages(accountId, timeoutMs: 1200);
        if (!mounted || _disposed) break;
        if (imported > 0) {
          await _handleIncomingRefresh(accountId);
        }
      } on Object {
        await Future<void>.delayed(const Duration(milliseconds: 1500));
      }
    }
    _syncLoopRunning = false;
  }

  Future<void> _handleIncomingRefresh(String accountId) async {
    final convId = ref.read(selectedConversationIdProvider);
    ref.invalidate(conversationsProvider);
    ref.invalidate(activeCallsProvider);
    ref.invalidate(topologyGraphProvider);
    if (convId != null) {
      final key = (accountId: accountId, conversationId: convId);
      ref.invalidate(messagesProvider(key));
      ref.invalidate(conversationMediaProvider(key));
      ref.invalidate(groupInfoProvider(key));
    }

    try {
      final convs = await ref.read(echoApiProvider).listConversations(accountId);
      if (!mounted) return;
      // If the currently-open conversation received new messages, immediately mark read & emit E2EE read receipt
      if (convId != null) {
        final openConv = convs.where((c) => c.id == convId).firstOrNull;
        if (openConv != null && openConv.unreadCount > 0) {
          await ref.read(echoApiProvider).updateConversationMeta(
                accountId: accountId,
                conversationId: convId,
                markRead: true,
              );
          ref.invalidate(conversationsProvider);
          final msgs = await ref.read(echoApiProvider).listMessages(accountId, convId);
          final lastIncoming = msgs.where((m) => !m.isOutgoing && !m.isSystemAlert).lastOrNull;
          if (lastIncoming != null) {
            unawaited(
              ref.read(echoApiProvider).sendReadReceipt(accountId, convId, lastIncoming.msgId),
            );
          }
        }
      }
      final unreadTotal = convs.where((c) => !c.muted).fold<int>(0, (acc, c) => acc + c.unreadCount);
      if (unreadTotal > _lastKnownUnreadTotal &&
          ref.read(uiPrefsProvider).desktopNotificationsEnabled) {
        final latest = convs.where((c) => !c.muted && c.unreadCount > 0).firstOrNull;
        if (latest != null) {
          unawaited(
            EchoDesktopUtils.showDesktopNotification(
              title: 'ECHO · ${latest.title}',
              body: latest.lastPreview,
            ),
          );
        }
      }
      _lastKnownUnreadTotal = unreadTotal;
    } on Object {
      // Non-fatal notification check.
    }
  }

  Future<void> _manualSync(String accountId) async {
    final s = ref.read(stringsProvider);
    try {
      final n = await ref.read(echoApiProvider).syncMessages(accountId);
      await _handleIncomingRefresh(accountId);
      ref.invalidate(nodeHealthProvider);
      _showToast(
        n > 0 ? s.t('home.syncFound', {'count': n}) : s.t('home.syncUpToDate'),
      );
    } on Object catch (e) {
      _showToast(s.t('home.syncFailed', {'error': e.toString()}), isError: true);
    }
  }

  void _jumpToMessage(String msgId, List<MessageView> messages) {
    setState(() => _highlightedMsgId = msgId);
    final idx = messages.indexWhere((m) => m.msgId == msgId);
    if (idx < 0 || !_scrollCtrl.hasClients) return;
    final maxExtent = _scrollCtrl.position.maxScrollExtent;
    if (maxExtent <= 0 || messages.length <= 1) return;
    final target = (maxExtent * (idx / (messages.length - 1))).clamp(0.0, maxExtent);
    unawaited(
      _scrollCtrl.animateTo(
        target,
        duration: const Duration(milliseconds: 260),
        curve: Curves.easeOutCubic,
      ),
    );
  }

  Future<void> _selectConversation(String accountId, ConversationSummary conv) async {
    _touchActivity();
    ref.read(selectedConversationIdProvider.notifier).state = conv.id;
    setState(() {
      _replyTarget = null;
      _editingTarget = null;
      _highlightedMsgId = null;
      _loadedDraftConvId = conv.id;
      _composerCtrl.text = conv.draftText;
    });
    _scrollToBottom(animated: false);

    if (conv.unreadCount > 0) {
      try {
        await ref.read(echoApiProvider).updateConversationMeta(
              accountId: accountId,
              conversationId: conv.id,
              markRead: true,
            );
        ref.invalidate(conversationsProvider);
        final msgs = await ref.read(echoApiProvider).listMessages(accountId, conv.id);
        final lastIncoming = msgs.where((m) => !m.isOutgoing && !m.isSystemAlert).lastOrNull;
        if (lastIncoming != null) {
          unawaited(
            ref.read(echoApiProvider).sendReadReceipt(accountId, conv.id, lastIncoming.msgId),
          );
        }
      } on Object {
        // Non-fatal read receipt error.
      }
    }
  }

  void _onComposerChanged(String accountId, ConversationSummary conv, String text) {
    _touchActivity();
    if (_editingTarget != null) return;

    // Auto-save draft debounced 600ms
    _draftTimer?.cancel();
    _draftTimer = Timer(const Duration(milliseconds: 600), () {
      if (!mounted) return;
      unawaited(
        ref.read(echoApiProvider).updateConversationMeta(
              accountId: accountId,
              conversationId: conv.id,
              draftText: text,
            ),
      );
    });

    // Throttled typing indicator (every 3.5s)
    if (text.trim().isNotEmpty &&
        !conv.id.startsWith('saved-') &&
        DateTime.now().difference(_lastTypingSent).inMilliseconds > 3500) {
      _lastTypingSent = DateTime.now();
      unawaited(
        ref.read(echoApiProvider).sendTyping(accountId, conv.id, isTyping: true),
      );
    }
  }

  Future<void> _sendOrCommitEdit(String accountId, ConversationSummary conv) async {
    _touchActivity();
    final text = _composerCtrl.text.trim();
    if (text.isEmpty || _sending) return;
    final s = ref.read(stringsProvider);

    // Dynamic `/` slash-command routing: matches ANY enabled WASM mod command (never hardcoded to `/poll`)
    if (_editingTarget == null && text.startsWith('/')) {
      final spaceIdx = text.indexOf(' ');
      final cmd = spaceIdx > 0 ? text.substring(0, spaceIdx) : text;
      final args = spaceIdx > 0 ? text.substring(spaceIdx + 1).trim() : '';
      final mods = ref.read(wasmModsProvider).valueOrNull ?? const <WasmModView>[];
      final matched = mods
          .where((m) => m.enabled && m.slashCommands.contains(cmd))
          .firstOrNull;
      if (matched != null) {
        setState(() => _sending = true);
        try {
          await ref.read(echoApiProvider).sendWasmSlashCommand(
                accountId: accountId,
                conversationId: conv.id,
                modId: matched.id,
                cmd: cmd,
                args: args,
              );
          _composerCtrl.clear();
          ref.invalidate(messagesProvider((accountId: accountId, conversationId: conv.id)));
          ref.invalidate(conversationsProvider);
          _scrollToBottom();
        } on Object catch (e) {
          _showToast(e.toString(), isError: true);
        } finally {
          if (mounted) setState(() => _sending = false);
        }
        return;
      }
    }

    setState(() => _sending = true);
    try {
      if (_editingTarget != null) {
        await ref.read(echoApiProvider).editMessage(
              accountId: accountId,
              conversationId: conv.id,
              msgId: _editingTarget!.msgId,
              newText: text,
            );
        _composerCtrl.clear();
        setState(() => _editingTarget = null);
        _showToast(s.t('home.editedOk'));
      } else {
        await ref.read(echoApiProvider).sendText(
              accountId,
              conv.id,
              text,
              replyToMsgId: _replyTarget?.msgId,
              replyToPreview: _replyTarget?.body,
            );
        _composerCtrl.clear();
        setState(() => _replyTarget = null);
        _scrollToBottom();
      }
      ref.invalidate(messagesProvider((accountId: accountId, conversationId: conv.id)));
      ref.invalidate(conversationsProvider);
    } on Object catch (e) {
      _showToast(s.t('home.sendFailed', {'error': e.toString()}), isError: true);
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _pickAndSendFile(String accountId, ConversationSummary conv) async {
    _touchActivity();
    final s = ref.read(stringsProvider);
    final picked = await EchoDesktopUtils.pickOpenFile(title: s.t('home.pickFileBtn'));
    if (picked != null) {
      await _sendAttachmentFile(accountId, conv, picked, '');
      return;
    }
    if (!mounted) return;
    // Graceful fallback dialog if native file chooser is not installed or cancelled
    final tokens = ref.read(activeThemeTokensProvider);
    final pathCtrl = TextEditingController();
    final capCtrl = TextEditingController();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: tokens.surfaceBgSidebar,
        title: Text(s.t('home.attachTitle')),
        content: SizedBox(
          width: 440,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                s.t('home.attachHintLarge'),
                style: TextStyle(fontSize: 12, color: tokens.textSecondary),
              ),
              const SizedBox(height: 10),
              MiuixTextField(
                controller: pathCtrl,
                label: s.t('home.attachPathHint'),
                useLabelAsPlaceholder: true,
              ),
              const SizedBox(height: 8),
              MiuixTextField(
                controller: capCtrl,
                label: s.t('home.attachCaptionHint'),
                useLabelAsPlaceholder: true,
              ),
            ],
          ),
        ),
        actions: [
          EchoActionButton(
            label: s.t('common.cancel'),
                                    onPressed: () => Navigator.of(ctx).pop(false),
          ),
          EchoActionButton(
            label: s.t('common.send'),
            primary: true,
                        onPressed: () => Navigator.of(ctx).pop(true),
          ),
        ],
      ),
    );
    final p = pathCtrl.text.trim();
    final cap = capCtrl.text.trim();
    pathCtrl.dispose();
    capCtrl.dispose();
    if (confirmed == true && p.isNotEmpty) {
      await _sendAttachmentFile(accountId, conv, p, cap);
    }
  }

  Future<void> _pasteClipboardImage(String accountId, ConversationSummary conv) async {
    _touchActivity();
    final s = ref.read(stringsProvider);
    final tempPng = await EchoDesktopUtils.readClipboardImageToTempFile();
    if (tempPng == null) {
      _showToast(s.t('home.pasteNoImage'), isError: true);
      return;
    }
    try {
      await _sendAttachmentFile(accountId, conv, tempPng, '');
    } finally {
      await EchoDesktopUtils.deleteTempFileQuietly(tempPng);
    }
  }

  Future<void> _sendAttachmentFile(
    String accountId,
    ConversationSummary conv,
    String filePath,
    String caption,
  ) async {
    final s = ref.read(stringsProvider);
    setState(() => _sending = true);
    try {
      await ref.read(echoApiProvider).sendAttachment(
            accountId: accountId,
            conversationId: conv.id,
            filePath: filePath,
            caption: caption,
          );
      final key = (accountId: accountId, conversationId: conv.id);
      ref.invalidate(messagesProvider(key));
      ref.invalidate(conversationMediaProvider(key));
      ref.invalidate(conversationsProvider);
      _scrollToBottom();
    } on Object catch (e) {
      _showToast(s.t('home.sendFailed', {'error': e.toString()}), isError: true);
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _saveAttachment(String accountId, MessageView msg) async {
    if (msg.attachmentRef == null) return;
    final s = ref.read(stringsProvider);
    final dest = await EchoDesktopUtils.pickSaveFile(
      suggestedName: msg.attachmentName ?? 'attachment.bin',
      title: s.t('home.exportFileBtn'),
    );
    if (dest == null) return;
    try {
      await ref.read(echoApiProvider).exportAttachment(
            accountId: accountId,
            chunkRef: msg.attachmentRef!,
            destPath: dest,
          );
      _showToast(s.t('home.exportedOk', {'path': dest}));
    } on Object catch (e) {
      _showToast(e.toString(), isError: true);
    }
  }

  Future<void> _openCreateConversationDialog(String accountId) async {
    final tokens = ref.read(activeThemeTokensProvider);
    final s = ref.read(stringsProvider);
    final peerCtrl = TextEditingController();
    final titleCtrl = TextEditingController();
    var isGroup = false;

    final created = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDlg) => AlertDialog(
          backgroundColor: tokens.surfaceBgSidebar,
          title: Text(s.t('home.newChatTitle')),
          content: SizedBox(
            width: 420,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Row(
                  children: [
                    EchoActionButton(
                      label: s.t('home.newChatTypeDirect'),
                      primary: !isGroup ,
                                            onPressed: () => setDlg(() => isGroup = false),
                    ),
                    const SizedBox(width: 8),
                    EchoActionButton(
                      label: s.t('home.newChatTypeGroup'),
                      primary: isGroup ,
                                            onPressed: () => setDlg(() => isGroup = true),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                MiuixTextField(
                  controller: peerCtrl,
                  label: isGroup ? s.t('home.newChatGroupSlugHint') : s.t('home.newChatPeerHint'), useLabelAsPlaceholder: true,
                ),
                const SizedBox(height: 8),
                MiuixTextField(
                  controller: titleCtrl,
                  label: s.t('home.newChatTitleHint'), useLabelAsPlaceholder: true,
                ),
              ],
            ),
          ),
          actions: [
            EchoActionButton(
              label: s.t('common.cancel'),
                                          onPressed: () => Navigator.of(ctx).pop(false),
            ),
            EchoActionButton(
              label: s.t('common.create'),
              primary: true,
                            onPressed: () => Navigator.of(ctx).pop(true),
            ),
          ],
        ),
      ),
    );
    final peer = peerCtrl.text.trim();
    final title = titleCtrl.text.trim();
    peerCtrl.dispose();
    titleCtrl.dispose();
    if (created != true || peer.isEmpty) return;

    try {
      final conv = await ref.read(echoApiProvider).createConversation(
            accountId: accountId,
            peerId: peer,
            title: title,
            isGroup: isGroup,
          );
      ref.invalidate(conversationsProvider);
      if (mounted) {
        await _selectConversation(accountId, conv);
      }
    } on Object catch (e) {
      _showToast(e.toString(), isError: true);
    }
  }

  Future<void> _openCreateFolderDialog() async {
    final tokens = ref.read(activeThemeTokensProvider);
    final s = ref.read(stringsProvider);
    final ctrl = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: tokens.surfaceBgSidebar,
        title: Text(s.t('home.folderAddTitle')),
        content: SizedBox(
          width: 360,
          child: MiuixTextField(
            controller: ctrl,
            label: s.t('home.folderAddHint'),
            useLabelAsPlaceholder: true,
          ),
        ),
        actions: [
          EchoActionButton(
            label: s.t('common.cancel'),
                                    onPressed: () => Navigator.of(ctx).pop(false),
          ),
          EchoActionButton(
            label: s.t('common.create'),
            primary: true,
                        onPressed: () => Navigator.of(ctx).pop(true),
          ),
        ],
      ),
    );
    final name = ctrl.text.trim();
    ctrl.dispose();
    if (ok == true && name.isNotEmpty) {
      await ref.read(uiPrefsProvider.notifier).addCustomFolder(name);
      ref.read(selectedFolderProvider.notifier).state = name;
    }
  }

  Future<void> _openAssignFolderDialog(String accountId, ConversationSummary conv) async {
    final tokens = ref.read(activeThemeTokensProvider);
    final s = ref.read(stringsProvider);
    final folders = ['私聊', '群组', ...ref.read(uiPrefsProvider).customFolders];
    final chosen = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: tokens.surfaceBgSidebar,
        title: Text(s.t('home.folderAssign')),
        content: SizedBox(
          width: 320,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              for (final f in folders)
                ListTile(
                  dense: true,
                  title: Text(f, style: TextStyle(color: tokens.textPrimary)),
                  onTap: () => Navigator.of(ctx).pop(f),
                ),
            ],
          ),
        ),
      ),
    );
    if (chosen != null) {
      await ref.read(echoApiProvider).updateConversationMeta(
            accountId: accountId,
            conversationId: conv.id,
            folder: chosen,
          );
      ref.invalidate(conversationsProvider);
    }
  }

  Future<void> _openRenameDialog(String accountId, ConversationSummary conv) async {
    final tokens = ref.read(activeThemeTokensProvider);
    final s = ref.read(stringsProvider);
    final ctrl = TextEditingController(text: conv.title);
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: tokens.surfaceBgSidebar,
        title: Text(s.t('home.renameChat')),
        content: SizedBox(
          width: 360,
          child: MiuixTextField(
            controller: ctrl,
            label: s.t('home.renameHint'),
            useLabelAsPlaceholder: true,
          ),
        ),
        actions: [
          EchoActionButton(
            label: s.t('common.cancel'),
                                    onPressed: () => Navigator.of(ctx).pop(false),
          ),
          EchoActionButton(
            label: s.t('common.save'),
            primary: true,
                        onPressed: () => Navigator.of(ctx).pop(true),
          ),
        ],
      ),
    );
    final newTitle = ctrl.text.trim();
    ctrl.dispose();
    if (ok == true && newTitle.isNotEmpty) {
      await ref.read(echoApiProvider).updateConversationMeta(
            accountId: accountId,
            conversationId: conv.id,
            title: newTitle,
          );
      ref.invalidate(conversationsProvider);
    }
  }

  Future<void> _confirmDeleteConversation(String accountId, ConversationSummary conv) async {
    final tokens = ref.read(activeThemeTokensProvider);
    final s = ref.read(stringsProvider);
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: tokens.surfaceBgSidebar,
        title: Text(s.t('home.deleteChat')),
        content: Text(s.t('home.deleteChatConfirm', {'title': conv.title})),
        actions: [
          EchoActionButton(
            label: s.t('common.cancel'),
                                    onPressed: () => Navigator.of(ctx).pop(false),
          ),
          EchoActionButton(
            label: s.t('common.delete'),
            danger: true,
                        onPressed: () => Navigator.of(ctx).pop(true),
          ),
        ],
      ),
    );
    if (ok != true) return;
    await ref.read(echoApiProvider).deleteConversation(accountId, conv.id);
    if (ref.read(selectedConversationIdProvider) == conv.id) {
      ref.read(selectedConversationIdProvider.notifier).state = null;
    }
    ref.invalidate(conversationsProvider);
  }

  void _openCryptoQuiz(String accountId, ConversationSummary conv, EchoThemeTokens tokens) {
    showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: tokens.surfaceBgSidebar,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
      ),
      builder: (_) => CryptoQuizSheet(
        initialPolicy: conv.cryptoPolicy,
        tokens: tokens,
        onApply: (nextPolicy, dualSigned) async {
          try {
            await ref.read(echoApiProvider).updateConversationPolicy(
                  accountId,
                  conv.id,
                  nextPolicy,
                  dualSignedApproved: dualSigned,
                );
            ref.invalidate(conversationsProvider);
            ref.invalidate(messagesProvider((accountId: accountId, conversationId: conv.id)));
            ref.invalidate(securityAuditProvider);
          } on Object catch (e) {
            _showToast(e.toString(), isError: true);
          }
        },
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final accountId = ref.watch(activeAccountIdProvider);
    final tokens = ref.watch(activeThemeTokensProvider);
    final prefs = ref.watch(uiPrefsProvider);
    final s = ref.watch(stringsProvider);

    if (accountId == null || accountId.isEmpty) {
      return const AuthPage();
    }

    final convsAsync = ref.watch(conversationsProvider);
    final unlockedAccounts = ref.watch(accountsProvider).valueOrNull ?? const <AccountSummary>[];
    final selectedFolder = ref.watch(selectedFolderProvider);
    final selectedConvId = ref.watch(selectedConversationIdProvider);
    final nodeHealth = ref.watch(nodeHealthProvider).valueOrNull;
    final activeCalls = ref.watch(activeCallsProvider).valueOrNull ?? const <ActiveCallView>[];
    final enabledMods = (ref.watch(wasmModsProvider).valueOrNull ?? const <WasmModView>[])
        .where((m) => m.enabled && m.slashCommands.isNotEmpty)
        .toList();

    final conversations = convsAsync.valueOrNull ?? const <ConversationSummary>[];
    final activeConv = selectedConvId == null
        ? null
        : conversations.where((c) => c.id == selectedConvId).firstOrNull;

    if (activeConv != null && _loadedDraftConvId != activeConv.id) {
      _loadedDraftConvId = activeConv.id;
      _composerCtrl.text = activeConv.draftText;
    }

    final messagesAsync = activeConv == null
        ? null
        : ref.watch(messagesProvider((accountId: accountId, conversationId: activeConv.id)));
    final messages = messagesAsync?.valueOrNull ?? const <MessageView>[];

    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => _touchActivity(),
      onPointerMove: (_) => _touchActivity(),
      child: Shortcuts(
        shortcuts: const <ShortcutActivator, Intent>{
          SingleActivator(LogicalKeyboardKey.keyK, control: true): _ShortcutGlobalSearchIntent(),
          SingleActivator(LogicalKeyboardKey.keyN, control: true): _ShortcutNewChatIntent(),
          SingleActivator(LogicalKeyboardKey.comma, control: true): _ShortcutSettingsIntent(),
          SingleActivator(LogicalKeyboardKey.keyV, control: true, shift: true):
              _ShortcutPasteImageIntent(),
          SingleActivator(LogicalKeyboardKey.escape): _ShortcutEscapeIntent(),
        },
        child: Actions(
          actions: <Type, Action<Intent>>{
            _ShortcutGlobalSearchIntent: CallbackAction<_ShortcutGlobalSearchIntent>(
              onInvoke: (_) {
                showGlobalSearchDialog(
                  context: context,
                  api: ref.read(echoApiProvider),
                  accountId: accountId,
                  conversations: conversations,
                  tokens: tokens,
                  strings: s,
                  onSelectConversation: (cid) {
                    final target = conversations.where((c) => c.id == cid).firstOrNull;
                    if (target != null) {
                      unawaited(_selectConversation(accountId, target));
                    }
                  },
                );
                return null;
              },
            ),
            _ShortcutNewChatIntent: CallbackAction<_ShortcutNewChatIntent>(
              onInvoke: (_) {
                unawaited(_openCreateConversationDialog(accountId));
                return null;
              },
            ),
            _ShortcutSettingsIntent: CallbackAction<_ShortcutSettingsIntent>(
              onInvoke: (_) {
                Navigator.of(context).push(
                  MaterialPageRoute<void>(builder: (_) => const SettingsPage()),
                );
                return null;
              },
            ),
            _ShortcutPasteImageIntent: CallbackAction<_ShortcutPasteImageIntent>(
              onInvoke: (_) {
                if (activeConv != null) {
                  unawaited(_pasteClipboardImage(accountId, activeConv));
                }
                return null;
              },
            ),
            _ShortcutEscapeIntent: CallbackAction<_ShortcutEscapeIntent>(
              onInvoke: (_) {
                if (_replyTarget != null || _editingTarget != null) {
                  setState(() {
                    _replyTarget = null;
                    _editingTarget = null;
                    _composerCtrl.clear();
                  });
                } else if (_showDetailPanel) {
                  setState(() => _showDetailPanel = false);
                }
                return null;
              },
            ),
          },
          child: Focus(
            autofocus: true,
            child: MiuixScaffold(
              containerColor: tokens.surfaceBgPrimary,
              content: (padding) => Padding(
                padding: padding,
                child: Stack(
                  children: [
                    Column(
                      children: [
                        EchoFramelessTitleBar(
                          tokens: tokens,
                          title: '${s.t('app.title')} · $accountId',
                        ),
                        if (activeCalls.isNotEmpty)
                          CallOverlayBar(
                            call: activeCalls.first,
                            prefs: prefs,
                            tokens: tokens,
                            strings: s,
                            onAnswer: () async {
                              await ref
                                  .read(echoApiProvider)
                                  .answerCall(accountId, activeCalls.first.callId);
                              ref.invalidate(activeCallsProvider);
                            },
                            onHangup: () async {
                              await ref
                                  .read(echoApiProvider)
                                  .endCall(accountId, activeCalls.first.callId);
                              ref.invalidate(activeCallsProvider);
                            },
                            onRotateKey: () async {
                              try {
                                final updated = await ref
                                    .read(echoApiProvider)
                                    .rotateCallKeyEpoch(accountId, activeCalls.first.callId);
                                ref.invalidate(activeCallsProvider);
                                _showToast('SFrame E#${updated.keyEpoch}');
                              } on Object catch (e) {
                                _showToast(e.toString(), isError: true);
                              }
                            },
                          ),
                        Expanded(
                          child: LayoutBuilder(
                            builder: (ctx, constraints) {
                              final isDesktop = constraints.maxWidth >= 820;
                              final showDetail =
                                  isDesktop && constraints.maxWidth >= 1120 && _showDetailPanel;

                              final sidebar = ChatSidebar(
                                activeAccountId: accountId,
                                unlockedAccounts: unlockedAccounts,
                                conversations: conversations,
                                selectedConversationId: selectedConvId,
                                selectedFolder: selectedFolder,
                                customFolders: prefs.customFolders,
                                filterController: _sidebarFilterCtrl,
                                tokens: tokens,
                                strings: s,
                                onSwitchAccount: (nextAcc) {
                                  ref.read(activeAccountIdProvider.notifier).state = nextAcc;
                                  ref.read(selectedConversationIdProvider.notifier).state = null;
                                  ref.invalidate(conversationsProvider);
                                  ref.invalidate(nodeHealthProvider);
                                },
                                onAddAccount: () => Navigator.of(context).push(
                                  MaterialPageRoute<void>(
                                    builder: (_) => const AuthPage(allowCancel: true),
                                  ),
                                ),
                                onJumpSavedMessages: () {
                                  final saved = conversations
                                      .where((c) => c.id.startsWith('saved-'))
                                      .firstOrNull;
                                  if (saved != null) {
                                    unawaited(_selectConversation(accountId, saved));
                                  }
                                },
                                onSelectFolder: (f) =>
                                    ref.read(selectedFolderProvider.notifier).state = f,
                                onCreateFolder: _openCreateFolderDialog,
                                onSelectConversation: (conv) =>
                                    _selectConversation(accountId, conv),
                                onOpenGlobalSearch: () => showGlobalSearchDialog(
                                  context: context,
                                  api: ref.read(echoApiProvider),
                                  accountId: accountId,
                                  conversations: conversations,
                                  tokens: tokens,
                                  strings: s,
                                  onSelectConversation: (cid) {
                                    final target =
                                        conversations.where((c) => c.id == cid).firstOrNull;
                                    if (target != null) {
                                      unawaited(_selectConversation(accountId, target));
                                    }
                                  },
                                ),
                                onCreateConversation: () => _openCreateConversationDialog(accountId),
                                onSyncNow: () => _manualSync(accountId),
                                onTogglePin: (conv) async {
                                  await ref.read(echoApiProvider).updateConversationMeta(
                                        accountId: accountId,
                                        conversationId: conv.id,
                                        pinned: !conv.pinned,
                                      );
                                  ref.invalidate(conversationsProvider);
                                },
                                onToggleMute: (conv) async {
                                  await ref.read(echoApiProvider).updateConversationMeta(
                                        accountId: accountId,
                                        conversationId: conv.id,
                                        muted: !conv.muted,
                                      );
                                  ref.invalidate(conversationsProvider);
                                },
                                onAssignFolder: (conv) => _openAssignFolderDialog(accountId, conv),
                                onRenameConversation: (conv) => _openRenameDialog(accountId, conv),
                                onDeleteConversation: (conv) =>
                                    _confirmDeleteConversation(accountId, conv),
                              );

                              final stage = activeConv == null
                                  ? _buildEmptyState(accountId, nodeHealth, tokens, s)
                                  : ChatStage(
                                      accountId: accountId,
                                      conversation: activeConv,
                                      messages: messages,
                                      prefs: prefs,
                                      wallpaper: prefs.chatWallpaper,
                                      tokens: tokens,
                                      strings: s,
                                      api: ref.read(echoApiProvider),
                                      scrollController: _scrollCtrl,
                                      composerController: _composerCtrl,
                                      composerFocusNode: _composerFocus,
                                      showJumpToBottom: _showJumpToBottom,
                                      sending: _sending,
                                      showBackButton: !isDesktop,
                                      showDetailPanel: _showDetailPanel,
                                      replyTarget: _replyTarget,
                                      editingTarget: _editingTarget,
                                      highlightedMsgId: _highlightedMsgId,
                                      onBack: () =>
                                          ref.read(selectedConversationIdProvider.notifier).state =
                                              null,
                                      onToggleDetailPanel: () {
                                        if (constraints.maxWidth >= 1120) {
                                          setState(() => _showDetailPanel = !_showDetailPanel);
                                        } else {
                                          unawaited(
                                            showModalBottomSheet<void>(
                                              context: context,
                                              isScrollControlled: true,
                                              backgroundColor: tokens.surfaceBgPrimary,
                                              builder: (sheetCtx) => SizedBox(
                                                height: MediaQuery.of(sheetCtx).size.height * 0.78,
                                                child: _buildDetailPanel(
                                                  accountId,
                                                  activeConv,
                                                  messages,
                                                  tokens,
                                                  s,
                                                ),
                                              ),
                                            ),
                                          );
                                        }
                                      },
                                      onOpenCryptoQuiz: () =>
                                          _openCryptoQuiz(accountId, activeConv, tokens),
                                      onStartVoiceCall: () async {
                                        try {
                                          await ref.read(echoApiProvider).startCall(
                                                accountId,
                                                activeConv.id,
                                                videoEnabled: false,
                                              );
                                          ref.invalidate(activeCallsProvider);
                                          ref.invalidate(securityAuditProvider);
                                        } on Object catch (e) {
                                          _showToast(e.toString(), isError: true);
                                        }
                                      },
                                      onStartVideoCall: () async {
                                        try {
                                          await ref.read(echoApiProvider).startCall(
                                                accountId,
                                                activeConv.id,
                                                videoEnabled: true,
                                              );
                                          ref.invalidate(activeCallsProvider);
                                          ref.invalidate(securityAuditProvider);
                                        } on Object catch (e) {
                                          _showToast(e.toString(), isError: true);
                                        }
                                      },
                                      onSendOrCommitEdit: () =>
                                          _sendOrCommitEdit(accountId, activeConv),
                                      onPickAndSendFile: () =>
                                          _pickAndSendFile(accountId, activeConv),
                                      onPasteClipboardImage: () =>
                                          _pasteClipboardImage(accountId, activeConv),
                                      enabledMods: enabledMods,
                                      onInvokeWasmModCommand: (mod, cmd) async {
                                        final args = await showWasmModCommandDialog(
                                          context: context,
                                          mod: mod,
                                          command: cmd,
                                          tokens: tokens,
                                          strings: s,
                                        );
                                        if (args == null) return;
                                        try {
                                          await ref.read(echoApiProvider).sendWasmSlashCommand(
                                                accountId: accountId,
                                                conversationId: activeConv.id,
                                                modId: mod.id,
                                                cmd: cmd,
                                                args: args,
                                              );
                                          ref.invalidate(
                                            messagesProvider((
                                              accountId: accountId,
                                              conversationId: activeConv.id,
                                            )),
                                          );
                                          ref.invalidate(conversationsProvider);
                                          _scrollToBottom();
                                        } on Object catch (e) {
                                          _showToast(e.toString(), isError: true);
                                        }
                                      },
                                      onComposerChanged: (txt) =>
                                          _onComposerChanged(accountId, activeConv, txt),
                                      onCancelReplyOrEdit: () => setState(() {
                                        _replyTarget = null;
                                        _editingTarget = null;
                                        _composerCtrl.clear();
                                      }),
                                      onCopyMessage: (txt) {
                                        Clipboard.setData(ClipboardData(text: txt));
                                        _showToast(s.t('home.copiedToast'));
                                      },
                                      onReplyMessage: (msg) {
                                        setState(() {
                                          _editingTarget = null;
                                          _replyTarget = msg;
                                        });
                                        _composerFocus.requestFocus();
                                      },
                                      onEditMessage: (msg) {
                                        setState(() {
                                          _replyTarget = null;
                                          _editingTarget = msg;
                                          _composerCtrl.text = msg.body;
                                        });
                                        _composerFocus.requestFocus();
                                      },
                                      onForwardMessage: (msg) async {
                                        final dest = await showForwardMessageDialog(
                                          context: context,
                                          conversations: conversations,
                                          tokens: tokens,
                                          strings: s,
                                        );
                                        if (dest == null) return;
                                        try {
                                          await ref.read(echoApiProvider).forwardMessage(
                                                accountId: accountId,
                                                fromConversationId: activeConv.id,
                                                msgId: msg.msgId,
                                                toConversationId: dest.id,
                                              );
                                          ref.invalidate(conversationsProvider);
                                          _showToast(
                                            s.t('home.forwardedOk', {'title': dest.title}),
                                          );
                                        } on Object catch (e) {
                                          _showToast(e.toString(), isError: true);
                                        }
                                      },
                                      onTogglePinMessage: (msg) async {
                                        final nextPin =
                                            activeConv.pinnedMsgId == msg.msgId ? '' : msg.msgId;
                                        await ref.read(echoApiProvider).updateConversationMeta(
                                              accountId: accountId,
                                              conversationId: activeConv.id,
                                              pinnedMsgId: nextPin,
                                            );
                                        ref.invalidate(conversationsProvider);
                                      },
                                      onRecallMessage: (msg) async {
                                        await ref.read(echoApiProvider).recallMessage(
                                              accountId,
                                              activeConv.id,
                                              msg.msgId,
                                            );
                                        final key = (
                                          accountId: accountId,
                                          conversationId: activeConv.id,
                                        );
                                        ref.invalidate(messagesProvider(key));
                                        ref.invalidate(conversationMediaProvider(key));
                                        ref.invalidate(conversationsProvider);
                                      },
                                      onSaveAttachment: (msg) => _saveAttachment(accountId, msg),
                                      onWasmCardAction: (msgId, modId, actionId) async {
                                        try {
                                          final res = await ref
                                              .read(echoApiProvider)
                                              .invokeWasmModAction(
                                                modId,
                                                actionId,
                                                accountId: accountId,
                                                conversationId: activeConv.id,
                                                targetMsgId: msgId,
                                              );
                                          ref.invalidate(
                                            messagesProvider((
                                              accountId: accountId,
                                              conversationId: activeConv.id,
                                            )),
                                          );
                                          _showToast(res);
                                        } on Object catch (e) {
                                          _showToast(e.toString(), isError: true);
                                        }
                                      },
                                      onJumpToBottom: () => _scrollToBottom(),
                                      onJumpToMessage: (mid) =>
                                          _jumpToMessage(mid, messages),
                                    );

                              if (!isDesktop) {
                                if (activeConv != null) {
                                  return stage;
                                }
                                return Column(
                                  children: [
                                    Expanded(child: sidebar),
                                    _buildMobileBottomNav(accountId, tokens, s),
                                  ],
                                );
                              }

                              return Row(
                                children: [
                                  _buildDesktopRail(accountId, nodeHealth, tokens, s),
                                  SizedBox(width: prefs.sidebarWidth, child: sidebar),
                                  MouseRegion(
                                    cursor: SystemMouseCursors.resizeColumn,
                                    child: GestureDetector(
                                      behavior: HitTestBehavior.translucent,
                                      onHorizontalDragUpdate: (details) {
                                        final next = (prefs.sidebarWidth + details.delta.dx)
                                            .clamp(240.0, 420.0);
                                        unawaited(
                                          ref.read(uiPrefsProvider.notifier).setSidebarWidth(next),
                                        );
                                      },
                                      child: Container(
                                        width: 5,
                                        color: tokens.borderSubtle,
                                      ),
                                    ),
                                  ),
                                  Expanded(child: stage),
                                  if (showDetail && activeConv != null)
                                    _buildDetailPanel(accountId, activeConv, messages, tokens, s),
                                ],
                              );
                            },
                          ),
                        ),
                      ],
                    ),
                    if (_toastText != null)
                      Positioned(
                        left: 0,
                        right: 0,
                        bottom: 18,
                        child: Center(
                          child: EchoGlassSurface(
                            prefs: prefs,
                            tokens: tokens,
                            cornerRadius: 12,
                            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 9),
                            child: Text(
                              _toastText!,
                              style: TextStyle(
                                fontSize: 12.5,
                                fontWeight: FontWeight.w600,
                                color: _toastIsError ? tokens.accentDanger : tokens.textPrimary,
                              ),
                            ),
                          ),
                        ),
                      ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildDetailPanel(
    String accountId,
    ConversationSummary activeConv,
    List<MessageView> messages,
    EchoThemeTokens tokens,
    EchoStrings s,
  ) {
    return ConversationDetailPanel(
      accountId: accountId,
      conversation: activeConv,
      messages: messages,
      tokens: tokens,
      strings: s,
      api: ref.read(echoApiProvider),
      onEditCryptoPolicy: () => _openCryptoQuiz(accountId, activeConv, tokens),
      onChangeTtl: (ttl) async {
        await ref.read(echoApiProvider).updateConversationMeta(
              accountId: accountId,
              conversationId: activeConv.id,
              disappearingTtlSecs: ttl,
            );
        ref.invalidate(conversationsProvider);
      },
      onToggleMute: () async {
        await ref.read(echoApiProvider).updateConversationMeta(
              accountId: accountId,
              conversationId: activeConv.id,
              muted: !activeConv.muted,
            );
        ref.invalidate(conversationsProvider);
      },
      onSaveAttachment: (msg) => _saveAttachment(accountId, msg),
      onGroupAddMember: (memberId) async {
        try {
          final info = await ref
              .read(echoApiProvider)
              .groupAddMember(accountId, activeConv.id, memberId);
          final key = (accountId: accountId, conversationId: activeConv.id);
          ref.invalidate(groupInfoProvider(key));
          ref.invalidate(messagesProvider(key));
          ref.invalidate(conversationsProvider);
          _showToast(
            s.t('home.groupMemberAdded', {'member': memberId, 'epoch': info.epoch}),
          );
        } on Object catch (e) {
          _showToast(e.toString(), isError: true);
        }
      },
      onGroupRemoveMember: (memberId) async {
        try {
          final info = await ref
              .read(echoApiProvider)
              .groupRemoveMember(accountId, activeConv.id, memberId);
          final key = (accountId: accountId, conversationId: activeConv.id);
          ref.invalidate(groupInfoProvider(key));
          ref.invalidate(messagesProvider(key));
          ref.invalidate(conversationsProvider);
          _showToast(
            s.t('home.groupMemberRemoved', {'member': memberId, 'epoch': info.epoch}),
          );
        } on Object catch (e) {
          _showToast(e.toString(), isError: true);
        }
      },
      onGroupUpdateAnnouncement: (ann) async {
        await ref
            .read(echoApiProvider)
            .groupUpdateAnnouncement(accountId, activeConv.id, ann);
        ref.invalidate(
          groupInfoProvider((accountId: accountId, conversationId: activeConv.id)),
        );
        ref.invalidate(conversationsProvider);
        _showToast(s.t('home.groupAnnouncementSaved'));
      },
      onGroupToggleRelay: (enabled) async {
        await ref.read(echoApiProvider).groupSetRelay(
              accountId,
              activeConv.id,
              enabled: enabled,
            );
        ref.invalidate(
          groupInfoProvider((accountId: accountId, conversationId: activeConv.id)),
        );
        ref.invalidate(topologyGraphProvider);
        _showToast(s.t('home.groupRelaySaved'));
      },
      onJumpToMessage: (mid) => _jumpToMessage(mid, messages),
    );
  }

  Widget _buildMobileBottomNav(
    String accountId,
    EchoThemeTokens tokens,
    EchoStrings s,
  ) {
    return Container(
      height: 58,
      decoration: BoxDecoration(
        color: tokens.surfaceBgPrimary,
        border: Border(top: BorderSide(color: tokens.borderSubtle)),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.spaceAround,
        children: [
          _railItem(Icons.chat_bubble_outline, s.t('home.railChats'), true, tokens, () {}),
          _railItem(
            Icons.extension_outlined,
            s.t('home.railMods'),
            false,
            tokens,
            () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => WasmModsPage(accountId: accountId)),
            ),
          ),
          _railItem(
            Icons.hub_outlined,
            s.t('home.railTopology'),
            false,
            tokens,
            () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const TopologySettingsPage()),
            ),
          ),
          _railItem(
            Icons.devices_outlined,
            s.t('home.railDevices'),
            false,
            tokens,
            () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => DevicesPage(accountId: accountId)),
            ),
          ),
          _railItem(
            Icons.settings_outlined,
            s.t('common.settings'),
            false,
            tokens,
            () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const SettingsPage()),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildDesktopRail(
    String accountId,
    NodeHealthView? health,
    EchoThemeTokens tokens,
    EchoStrings s,
  ) {
    final online = health?.online ?? false;
    return Container(
      width: 68,
      decoration: BoxDecoration(
        color: tokens.surfaceBgPrimary,
        border: Border(right: BorderSide(color: tokens.borderSubtle)),
      ),
      child: Column(
        children: [
          const SizedBox(height: 14),
          Tooltip(
            message: health == null
                ? s.t('home.nodeChecking')
                : online
                    ? s.t('home.nodeOnline', {'host': health.nodeHost, 'rtt': health.rttMs})
                    : s.t('home.nodeOffline', {'host': health.nodeHost}),
            child: Container(
              width: 12,
              height: 12,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: online ? tokens.routeDirect : tokens.accentDanger,
              ),
            ),
          ),
          const SizedBox(height: 18),
          _railItem(Icons.chat_bubble_outline, s.t('home.railChats'), true, tokens, () {}),
          _railItem(
            Icons.extension_outlined,
            s.t('home.railMods'),
            false,
            tokens,
            () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => WasmModsPage(accountId: accountId)),
            ),
          ),
          _railItem(
            Icons.hub_outlined,
            s.t('home.railTopology'),
            false,
            tokens,
            () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const TopologySettingsPage()),
            ),
          ),
          _railItem(
            Icons.devices_outlined,
            s.t('home.railDevices'),
            false,
            tokens,
            () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => DevicesPage(accountId: accountId)),
            ),
          ),
          const Spacer(),
          _railItem(
            Icons.settings_outlined,
            s.t('common.settings'),
            false,
            tokens,
            () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const SettingsPage()),
            ),
          ),
          const SizedBox(height: 14),
        ],
      ),
    );
  }

  Widget _railItem(
    IconData icon,
    String label,
    bool active,
    EchoThemeTokens tokens,
    VoidCallback onTap,
  ) {
    final color = active ? tokens.accentPrimary : tokens.textSecondary;
    return InkWell(
      onTap: onTap,
      borderRadius: BorderRadius.circular(12),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 10, horizontal: 6),
        child: Column(
          children: [
            Icon(icon, size: 20, color: color),
            const SizedBox(height: 4),
            Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(fontSize: 10, color: color, fontWeight: FontWeight.w600),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildEmptyState(
    String accountId,
    NodeHealthView? health,
    EchoThemeTokens tokens,
    EchoStrings s,
  ) {
    final online = health?.online ?? false;
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 440),
        child: EchoGlassSurface(
          prefs: ref.watch(uiPrefsProvider),
          tokens: tokens,
          cornerRadius: 20,
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                s.t('home.emptyTitle'),
                style: TextStyle(
                  fontSize: 18,
                  fontWeight: FontWeight.w700,
                  color: tokens.textPrimary,
                ),
              ),
              const SizedBox(height: 8),
              Text(
                s.t('home.emptySubtitle'),
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 12.5, color: tokens.textSecondary),
              ),
              const SizedBox(height: 16),
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
                decoration: BoxDecoration(
                  color: tokens.surfaceBgPrimary.withValues(alpha: 0.7),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(color: tokens.borderSubtle),
                ),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        accountId,
                        style: TextStyle(
                          fontFamily: 'monospace',
                          fontSize: 12,
                          color: tokens.textPrimary,
                        ),
                      ),
                    ),
                    EchoActionButton(
                      label: s.t('home.copyId'),
                                                                  onPressed: () {
                        Clipboard.setData(ClipboardData(text: accountId));
                        _showToast(s.t('home.copiedToast'));
                      },
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 10),
              Text(
                health == null
                    ? s.t('home.nodeChecking')
                    : online
                        ? s.t('home.nodeOnline', {'host': health.nodeHost, 'rtt': health.rttMs})
                        : s.t('home.nodeOffline', {'host': health.nodeHost}),
                style: TextStyle(
                  fontSize: 12,
                  color: online ? tokens.routeDirect : tokens.accentDanger,
                ),
              ),
              const SizedBox(height: 18),
              EchoActionButton(
                label: s.t('home.newChatCta'),
                primary: true,
                onPressed: () => _openCreateConversationDialog(accountId),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
