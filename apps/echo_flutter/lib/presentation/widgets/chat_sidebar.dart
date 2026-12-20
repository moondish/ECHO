import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'echo_action_button.dart';

import '../../application/models.dart';
import '../../infrastructure/i18n/lang_pack_store.dart';
import '../theme/echo_theme_tokens.dart';

/// Deterministic Monet-harmonized avatar badge computed from peer/conversation ID.
Color echoMonetAvatarColor(String seed, Color fallback) {
  if (seed.isEmpty) return fallback;
  var hash = 2166136261;
  for (final code in seed.codeUnits) {
    hash ^= code;
    hash = (hash * 16777619) & 0x7fffffff;
  }
  final hue = (hash % 360).toDouble();
  return HSLColor.fromAHSL(1.0, hue, 0.56, 0.44).toColor();
}

String echoAvatarInitials(String title) {
  final trimmed = title.trim();
  if (trimmed.isEmpty) return 'E';
  return trimmed.substring(0, 1).toUpperCase();
}

String echoFormatShortTime(int ms) {
  if (ms <= 0) return '';
  final dt = DateTime.fromMillisecondsSinceEpoch(ms);
  final now = DateTime.now();
  if (dt.year == now.year && dt.month == now.month && dt.day == now.day) {
    return '${dt.hour.toString().padLeft(2, '0')}:${dt.minute.toString().padLeft(2, '0')}';
  }
  return '${dt.month.toString().padLeft(2, '0')}/${dt.day.toString().padLeft(2, '0')}';
}

/// Modular conversation sidebar featuring:
/// - Multi-account switcher header + Saved Messages shortcut
/// - Folder filter capsule bar (`All`, `Unread`, `Direct`, `Groups`, custom folders + `+ New`)
/// - Instant sidebar filter + Global FTS5 search trigger (`Ctrl+K`) + New Chat (`Ctrl+N`)
/// - Monet avatars, `[Draft]` badge, mute state, live `Typing...`, unread pills & context menu
class ChatSidebar extends StatelessWidget {
  const ChatSidebar({
    super.key,
    required this.activeAccountId,
    required this.unlockedAccounts,
    required this.conversations,
    required this.selectedConversationId,
    required this.selectedFolder,
    required this.customFolders,
    required this.filterController,
    required this.tokens,
    required this.strings,
    required this.onSwitchAccount,
    required this.onAddAccount,
    required this.onJumpSavedMessages,
    required this.onSelectFolder,
    required this.onCreateFolder,
    required this.onSelectConversation,
    required this.onOpenGlobalSearch,
    required this.onCreateConversation,
    required this.onSyncNow,
    required this.onTogglePin,
    required this.onToggleMute,
    required this.onAssignFolder,
    required this.onRenameConversation,
    required this.onDeleteConversation,
  });

  final String activeAccountId;
  final List<AccountSummary> unlockedAccounts;
  final List<ConversationSummary> conversations;
  final String? selectedConversationId;
  final String selectedFolder;
  final List<String> customFolders;
  final TextEditingController filterController;
  final EchoThemeTokens tokens;
  final EchoStrings strings;
  final void Function(String accountId) onSwitchAccount;
  final VoidCallback onAddAccount;
  final VoidCallback onJumpSavedMessages;
  final void Function(String folderKey) onSelectFolder;
  final VoidCallback onCreateFolder;
  final void Function(ConversationSummary conv) onSelectConversation;
  final VoidCallback onOpenGlobalSearch;
  final VoidCallback onCreateConversation;
  final VoidCallback onSyncNow;
  final void Function(ConversationSummary conv) onTogglePin;
  final void Function(ConversationSummary conv) onToggleMute;
  final void Function(ConversationSummary conv) onAssignFolder;
  final void Function(ConversationSummary conv) onRenameConversation;
  final void Function(ConversationSummary conv) onDeleteConversation;

  List<ConversationSummary> _filtered() {
    final q = filterController.text.trim().toLowerCase();
    return conversations.where((c) {
      final folderMatch = switch (selectedFolder) {
        'all' => true,
        'unread' => c.unreadCount > 0,
        'direct' => !c.isGroup && !c.id.startsWith('saved-'),
        'group' => c.isGroup,
        _ => c.folder == selectedFolder,
      };
      if (!folderMatch) return false;
      if (q.isEmpty) return true;
      return c.title.toLowerCase().contains(q) ||
          c.peerId.toLowerCase().contains(q) ||
          c.lastPreview.toLowerCase().contains(q);
    }).toList();
  }

  @override
  Widget build(BuildContext context) {
    final filtered = _filtered();
    final totalUnread = conversations.fold<int>(0, (acc, c) => acc + c.unreadCount);

    return ColoredBox(
      color: tokens.surfaceBgSidebar,
      child: Column(
        children: [
          // Top Account Switcher & Quick Actions
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 12, 12, 6),
            child: Row(
              children: [
                Expanded(
                  child: PopupMenuButton<String>(
                    tooltip: strings.t('home.switchAccountTitle'),
                    color: tokens.surfaceBgElevated,
                    onSelected: (val) {
                      if (val == '__add__') {
                        onAddAccount();
                      } else {
                        onSwitchAccount(val);
                      }
                    },
                    itemBuilder: (_) => [
                      for (final acc in unlockedAccounts)
                        PopupMenuItem<String>(
                          value: acc.accountId,
                          child: Row(
                            children: [
                              Expanded(
                                child: Text(
                                  acc.accountId,
                                  overflow: TextOverflow.ellipsis,
                                  style: TextStyle(
                                    fontSize: 12.5,
                                    fontWeight: acc.accountId == activeAccountId
                                        ? FontWeight.w700
                                        : FontWeight.w400,
                                    color: tokens.textPrimary,
                                  ),
                                ),
                              ),
                              if (acc.accountId == activeAccountId)
                                Text(
                                  '*',
                                  style: TextStyle(
                                    color: tokens.accentPrimary,
                                    fontWeight: FontWeight.w700,
                                  ),
                                ),
                            ],
                          ),
                        ),
                      const PopupMenuDivider(),
                      PopupMenuItem<String>(
                        value: '__add__',
                        child: Text(
                          strings.t('home.switchAccountAdd'),
                          style: TextStyle(fontSize: 12.5, color: tokens.accentPrimary),
                        ),
                      ),
                    ],
                    child: Container(
                      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                      decoration: BoxDecoration(
                        color: tokens.surfaceBgElevated.withValues(alpha: 0.7),
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: tokens.borderSubtle),
                      ),
                      child: Row(
                        children: [
                          Container(
                            width: 22,
                            height: 22,
                            alignment: Alignment.center,
                            decoration: BoxDecoration(
                              shape: BoxShape.circle,
                              color: echoMonetAvatarColor(activeAccountId, tokens.accentPrimary),
                            ),
                            child: Text(
                              echoAvatarInitials(activeAccountId),
                              style: const TextStyle(
                                fontSize: 11,
                                fontWeight: FontWeight.w700,
                                color: Colors.white,
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              activeAccountId,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                                color: tokens.textPrimary,
                              ),
                            ),
                          ),
                          Icon(Icons.unfold_more, size: 15, color: tokens.textSecondary),
                        ],
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 6),
                EchoActionButton(
                  label: strings.t('home.savedMessagesBtn'),
                                                      onPressed: onJumpSavedMessages,
                ),
              ],
            ),
          ),

          // Instant Filter + Global Search + New Chat + Sync
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 2, 12, 6),
            child: Row(
              children: [
                Expanded(
                  child: MiuixTextField(
                    controller: filterController,
                    singleLine: true,
                  ),
                ),
                const SizedBox(width: 6),
                Tooltip(
                  message: strings.t('home.globalSearchTooltip'),
                  child: MiuixIconButton(
                    onPressed: onOpenGlobalSearch,
                    child: Icon(Icons.search, size: 18, color: tokens.textSecondary),
                  ),
                ),
                Tooltip(
                  message: strings.t('home.newChatTooltip'),
                  child: MiuixIconButton(
                    onPressed: onCreateConversation,
                    child: Icon(Icons.add_comment_outlined, size: 18, color: tokens.accentPrimary),
                  ),
                ),
                Tooltip(
                  message: strings.t('home.syncTooltip'),
                  child: MiuixIconButton(
                    onPressed: onSyncNow,
                    child: Icon(Icons.sync, size: 18, color: tokens.textSecondary),
                  ),
                ),
              ],
            ),
          ),

          // Folder Filter Pills
          SizedBox(
            height: 34,
            child: ListView(
              scrollDirection: Axis.horizontal,
              padding: const EdgeInsets.symmetric(horizontal: 12),
              children: [
                _folderPill('all', strings.t('home.folderAll')),
                const SizedBox(width: 6),
                _folderPill(
                  'unread',
                  totalUnread > 0
                      ? '${strings.t('home.folderUnread')} ($totalUnread)'
                      : strings.t('home.folderUnread'),
                ),
                const SizedBox(width: 6),
                _folderPill('direct', strings.t('home.folderDirect')),
                const SizedBox(width: 6),
                _folderPill('group', strings.t('home.folderGroup')),
                for (final f in customFolders) ...[
                  const SizedBox(width: 6),
                  _folderPill(f, f),
                ],
                const SizedBox(width: 6),
                InkWell(
                  borderRadius: BorderRadius.circular(14),
                  onTap: onCreateFolder,
                  child: Container(
                    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                    decoration: BoxDecoration(
                      borderRadius: BorderRadius.circular(14),
                      border: Border.all(color: tokens.borderSubtle),
                    ),
                    child: Text(
                      '+ ${strings.t('home.folderAdd')}',
                      style: TextStyle(fontSize: 11.5, color: tokens.textSecondary),
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 6),
          Divider(height: 1, color: tokens.borderSubtle),

          // Conversation List
          Expanded(
            child: filtered.isEmpty
                ? Center(
                    child: Padding(
                      padding: const EdgeInsets.all(20),
                      child: Text(
                        strings.t('home.noConversations'),
                        textAlign: TextAlign.center,
                        style: TextStyle(color: tokens.textSecondary, fontSize: 12.5),
                      ),
                    ),
                  )
                : ListView.builder(
                    padding: const EdgeInsets.symmetric(vertical: 4),
                    itemCount: filtered.length,
                    itemBuilder: (ctx, i) {
                      final conv = filtered[i];
                      final selected = conv.id == selectedConversationId;
                      final avatarColor = echoMonetAvatarColor(
                        conv.peerId.isNotEmpty ? conv.peerId : conv.title,
                        tokens.accentPrimary,
                      );
                      final hasDraft = conv.draftText.trim().isNotEmpty;

                      return Padding(
                        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                        child: Material(
                          color: selected
                              ? tokens.accentPrimary.withValues(alpha: 0.16)
                              : Colors.transparent,
                          borderRadius: BorderRadius.circular(12),
                          child: InkWell(
                            borderRadius: BorderRadius.circular(12),
                            onTap: () => onSelectConversation(conv),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 9),
                              child: Row(
                                children: [
                                  Container(
                                    width: 38,
                                    height: 38,
                                    alignment: Alignment.center,
                                    decoration: BoxDecoration(
                                      shape: BoxShape.circle,
                                      color: avatarColor,
                                    ),
                                    child: Text(
                                      echoAvatarInitials(conv.title),
                                      style: const TextStyle(
                                        color: Colors.white,
                                        fontSize: 14,
                                        fontWeight: FontWeight.w700,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(width: 10),
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Row(
                                          children: [
                                            Expanded(
                                              child: Text(
                                                conv.title,
                                                maxLines: 1,
                                                overflow: TextOverflow.ellipsis,
                                                style: TextStyle(
                                                  fontSize: 13,
                                                  fontWeight: FontWeight.w600,
                                                  color: tokens.textPrimary,
                                                ),
                                              ),
                                            ),
                                            if (conv.pinned)
                                              Padding(
                                                padding: const EdgeInsets.only(left: 4),
                                                child: Text(
                                                  '[${strings.t('home.pinnedTag')}]',
                                                  style: TextStyle(
                                                    fontSize: 9.5,
                                                    fontWeight: FontWeight.w700,
                                                    color: tokens.accentPrimary,
                                                  ),
                                                ),
                                              ),
                                            if (conv.muted)
                                              Padding(
                                                padding: const EdgeInsets.only(left: 4),
                                                child: Text(
                                                  '[${strings.t('home.mutedTag')}]',
                                                  style: TextStyle(
                                                    fontSize: 9.5,
                                                    color: tokens.textSecondary,
                                                  ),
                                                ),
                                              ),
                                            const SizedBox(width: 6),
                                            Text(
                                              echoFormatShortTime(conv.lastMessageAtMs),
                                              style: TextStyle(
                                                fontSize: 10.5,
                                                color: tokens.textSecondary,
                                              ),
                                            ),
                                          ],
                                        ),
                                        const SizedBox(height: 3),
                                        Row(
                                          children: [
                                            Expanded(
                                              child: conv.peerTyping
                                                  ? Text(
                                                      strings.t('home.typingLabel'),
                                                      maxLines: 1,
                                                      overflow: TextOverflow.ellipsis,
                                                      style: TextStyle(
                                                        fontSize: 11.5,
                                                        fontWeight: FontWeight.w600,
                                                        color: tokens.accentPrimary,
                                                      ),
                                                    )
                                                  : hasDraft
                                                      ? Text(
                                                          '${strings.t('home.draftBadge')} ${conv.draftText}',
                                                          maxLines: 1,
                                                          overflow: TextOverflow.ellipsis,
                                                          style: TextStyle(
                                                            fontSize: 11.5,
                                                            color: tokens.accentDanger,
                                                          ),
                                                        )
                                                      : Text(
                                                          conv.lastPreview,
                                                          maxLines: 1,
                                                          overflow: TextOverflow.ellipsis,
                                                          style: TextStyle(
                                                            fontSize: 11.5,
                                                            color: tokens.textSecondary,
                                                          ),
                                                        ),
                                            ),
                                            if (conv.unreadCount > 0)
                                              Container(
                                                margin: const EdgeInsets.only(left: 6),
                                                padding: const EdgeInsets.symmetric(
                                                  horizontal: 6,
                                                  vertical: 2,
                                                ),
                                                decoration: BoxDecoration(
                                                  color: conv.muted
                                                      ? tokens.textSecondary.withValues(alpha: 0.4)
                                                      : tokens.accentPrimary,
                                                  borderRadius: BorderRadius.circular(10),
                                                ),
                                                child: Text(
                                                  '${conv.unreadCount}',
                                                  style: const TextStyle(
                                                    fontSize: 10.5,
                                                    fontWeight: FontWeight.w700,
                                                    color: Colors.white,
                                                  ),
                                                ),
                                              ),
                                            PopupMenuButton<String>(
                                              padding: EdgeInsets.zero,
                                              iconSize: 16,
                                              color: tokens.surfaceBgElevated,
                                              icon: Icon(
                                                Icons.more_horiz,
                                                size: 16,
                                                color: tokens.textSecondary,
                                              ),
                                              onSelected: (action) {
                                                switch (action) {
                                                  case 'pin':
                                                    onTogglePin(conv);
                                                  case 'mute':
                                                    onToggleMute(conv);
                                                  case 'folder':
                                                    onAssignFolder(conv);
                                                  case 'rename':
                                                    onRenameConversation(conv);
                                                  case 'delete':
                                                    onDeleteConversation(conv);
                                                }
                                              },
                                              itemBuilder: (_) => [
                                                PopupMenuItem(
                                                  value: 'pin',
                                                  child: Text(
                                                    conv.pinned
                                                        ? strings.t('home.unpinChat')
                                                        : strings.t('home.pinChat'),
                                                  ),
                                                ),
                                                PopupMenuItem(
                                                  value: 'mute',
                                                  child: Text(
                                                    conv.muted
                                                        ? strings.t('home.unmuteChat')
                                                        : strings.t('home.muteChat'),
                                                  ),
                                                ),
                                                PopupMenuItem(
                                                  value: 'folder',
                                                  child: Text(strings.t('home.folderAssign')),
                                                ),
                                                PopupMenuItem(
                                                  value: 'rename',
                                                  child: Text(strings.t('home.renameChat')),
                                                ),
                                                if (!conv.id.startsWith('saved-'))
                                                  PopupMenuItem(
                                                    value: 'delete',
                                                    child: Text(
                                                      strings.t('home.deleteChat'),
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
                                ],
                              ),
                            ),
                          ),
                        ),
                      );
                    },
                  ),
          ),
        ],
      ),
    );
  }

  Widget _folderPill(String key, String label) {
    final active = selectedFolder == key;
    return InkWell(
      borderRadius: BorderRadius.circular(14),
      onTap: () => onSelectFolder(key),
      child: Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
        decoration: BoxDecoration(
          color: active
              ? tokens.accentPrimary.withValues(alpha: 0.22)
              : tokens.surfaceBgElevated.withValues(alpha: 0.55),
          borderRadius: BorderRadius.circular(14),
          border: Border.all(
            color: active ? tokens.accentPrimary : tokens.borderSubtle,
          ),
        ),
        child: Text(
          label,
          style: TextStyle(
            fontSize: 11.5,
            fontWeight: active ? FontWeight.w700 : FontWeight.w500,
            color: active ? tokens.accentPrimary : tokens.textSecondary,
          ),
        ),
      ),
    );
  }
}
