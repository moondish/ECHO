import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'echo_action_button.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../application/echo_api.dart';
import '../../application/models.dart';
import '../../application/providers.dart';
import '../../infrastructure/i18n/lang_pack_store.dart';
import '../theme/echo_theme_tokens.dart';
import 'attachment_bubble.dart';

/// Right-hand Security, Media, PQ-MLS Group, and In-Chat Find Center.
class ConversationDetailPanel extends ConsumerStatefulWidget {
  const ConversationDetailPanel({
    super.key,
    required this.accountId,
    required this.conversation,
    required this.messages,
    required this.tokens,
    required this.strings,
    required this.api,
    required this.onEditCryptoPolicy,
    required this.onChangeTtl,
    required this.onToggleMute,
    required this.onSaveAttachment,
    required this.onGroupAddMember,
    required this.onGroupRemoveMember,
    required this.onGroupUpdateAnnouncement,
    required this.onGroupToggleRelay,
    required this.onJumpToMessage,
  });

  final String accountId;
  final ConversationSummary conversation;
  final List<MessageView> messages;
  final EchoThemeTokens tokens;
  final EchoStrings strings;
  final EchoApi api;
  final VoidCallback onEditCryptoPolicy;
  final void Function(int ttlSecs) onChangeTtl;
  final VoidCallback onToggleMute;
  final void Function(MessageView msg) onSaveAttachment;
  final Future<void> Function(String memberId) onGroupAddMember;
  final Future<void> Function(String memberId) onGroupRemoveMember;
  final Future<void> Function(String announcement) onGroupUpdateAnnouncement;
  final Future<void> Function(bool enabled) onGroupToggleRelay;
  final void Function(String msgId) onJumpToMessage;

  @override
  ConsumerState<ConversationDetailPanel> createState() => _ConversationDetailPanelState();
}

class _ConversationDetailPanelState extends ConsumerState<ConversationDetailPanel> {
  String _tab = 'security';
  final TextEditingController _inChatQueryCtrl = TextEditingController();
  final TextEditingController _addMemberCtrl = TextEditingController();
  final TextEditingController _announcementCtrl = TextEditingController();
  String _lastAnnouncementConvId = '';

  @override
  void dispose() {
    _inChatQueryCtrl.dispose();
    _addMemberCtrl.dispose();
    _announcementCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final s = widget.strings;
    final t = widget.tokens;
    final conv = widget.conversation;
    if (_tab == 'group' && !conv.isGroup) {
      _tab = 'security';
    }
    if (_lastAnnouncementConvId != conv.id) {
      _lastAnnouncementConvId = conv.id;
      _announcementCtrl.text = conv.groupAnnouncement;
    }

    return Container(
      width: 310,
      decoration: BoxDecoration(
        color: t.surfaceBgSidebar,
        border: Border(left: BorderSide(color: t.borderSubtle)),
      ),
      child: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 12, 12, 8),
            child: Row(
              children: [
                _tabPill('security', s.t('home.detailTabSecurity')),
                const SizedBox(width: 6),
                _tabPill('media', s.t('home.detailTabMedia')),
                if (conv.isGroup) ...[
                  const SizedBox(width: 6),
                  _tabPill('group', s.t('home.detailTabGroup')),
                ],
                const SizedBox(width: 6),
                _tabPill('search', s.t('home.detailTabSearch')),
              ],
            ),
          ),
          Divider(height: 1, color: t.borderSubtle),
          Expanded(
            child: switch (_tab) {
              'media' => _buildMediaTab(),
              'group' => _buildGroupTab(),
              'search' => _buildFindTab(),
              _ => _buildSecurityTab(),
            },
          ),
        ],
      ),
    );
  }

  Widget _tabPill(String id, String label) {
    final active = _tab == id;
    return Expanded(
      child: InkWell(
        borderRadius: BorderRadius.circular(10),
        onTap: () => setState(() => _tab = id),
        child: Container(
          padding: const EdgeInsets.symmetric(vertical: 7),
          alignment: Alignment.center,
          decoration: BoxDecoration(
            color: active
                ? widget.tokens.accentPrimary.withValues(alpha: 0.2)
                : widget.tokens.surfaceBgElevated.withValues(alpha: 0.5),
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: active ? widget.tokens.accentPrimary : widget.tokens.borderSubtle,
            ),
          ),
          child: Text(
            label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontSize: 11.5,
              fontWeight: active ? FontWeight.w700 : FontWeight.w500,
              color: active ? widget.tokens.accentPrimary : widget.tokens.textSecondary,
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildSecurityTab() {
    final s = widget.strings;
    final t = widget.tokens;
    final conv = widget.conversation;
    final fpAsync = ref.watch(
      peerFingerprintProvider((accountId: widget.accountId, conversationId: conv.id)),
    );

    final ttlOptions = <(int, String)>[
      (0, s.t('home.ttlOff')),
      (300, s.t('home.ttl5m')),
      (3600, s.t('home.ttl1h')),
      (86400, s.t('home.ttl24h')),
      (604800, s.t('home.ttl7d')),
    ];

    return ListView(
      padding: const EdgeInsets.all(14),
      children: [
        Text(
          s.t('home.detailFingerprintTitle'),
          style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700, color: t.textPrimary),
        ),
        const SizedBox(height: 8),
        fpAsync.when(
          loading: () => const MiuixLinearProgressIndicator(),
          error: (e, _) => Text('$e', style: TextStyle(color: t.accentDanger, fontSize: 12)),
          data: (fp) => Container(
            padding: const EdgeInsets.all(12),
            decoration: BoxDecoration(
              color: t.surfaceBgPrimary.withValues(alpha: 0.65),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: t.borderSubtle),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  fp.peerVerifiedOnline
                      ? s.t('home.detailFingerprintVerified')
                      : s.t('home.detailFingerprintLocal'),
                  style: TextStyle(
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: fp.peerVerifiedOnline ? t.accentPqcBadge : t.textSecondary,
                  ),
                ),
                const SizedBox(height: 8),
                SelectableText(
                  fp.safetyNumber,
                  style: TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 11.5,
                    color: t.textPrimary,
                    height: 1.5,
                  ),
                ),
                const SizedBox(height: 8),
                Text(
                  '${s.t('home.detailSasLabel')}: ${fp.sasCode}',
                  style: TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: t.accentPrimary,
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Text(
          s.t('home.detailDisappearingTitle'),
          style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700, color: t.textPrimary),
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            for (final (secs, label) in ttlOptions)
              EchoActionButton(
                label: label,
                primary: conv.disappearingTtlSecs == secs,
                                onPressed: () => widget.onChangeTtl(secs),
              ),
          ],
        ),
        const SizedBox(height: 16),
        EchoActionButton(
          label: conv.muted ? s.t('home.unmuteChat') : s.t('home.muteChat'),
                              onPressed: widget.onToggleMute,
        ),
        const SizedBox(height: 10),
        EchoActionButton(
          label: s.t('home.cryptoBtn'),
          primary: true,
                    onPressed: widget.onEditCryptoPolicy,
        ),
      ],
    );
  }

  Widget _buildMediaTab() {
    final mediaAsync = ref.watch(
      conversationMediaProvider((
        accountId: widget.accountId,
        conversationId: widget.conversation.id,
      )),
    );
    return mediaAsync.when(
      loading: () => const Center(child: SizedBox(width: 100, child: MiuixLinearProgressIndicator())),
      error: (e, _) => Center(
        child: Text('$e', style: TextStyle(color: widget.tokens.accentDanger, fontSize: 12)),
      ),
      data: (items) {
        if (items.isEmpty) {
          return Center(
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Text(
                widget.strings.t('home.detailMediaEmpty'),
                style: TextStyle(color: widget.tokens.textSecondary, fontSize: 12.5),
              ),
            ),
          );
        }
        return ListView.separated(
          padding: const EdgeInsets.all(12),
          itemCount: items.length,
          separatorBuilder: (_, _) => const SizedBox(height: 10),
          itemBuilder: (_, idx) {
            final msg = items[items.length - 1 - idx];
            return AttachmentBubble(
              accountId: widget.accountId,
              message: msg,
              api: widget.api,
              tokens: widget.tokens,
              compact: true,
              saveLabel: widget.strings.t('home.exportFileBtn'),
              onSaveAs: () => widget.onSaveAttachment(msg),
            );
          },
        );
      },
    );
  }

  Widget _buildGroupTab() {
    final s = widget.strings;
    final t = widget.tokens;
    final groupAsync = ref.watch(
      groupInfoProvider((accountId: widget.accountId, conversationId: widget.conversation.id)),
    );

    return groupAsync.when(
      loading: () => const Center(child: SizedBox(width: 100, child: MiuixLinearProgressIndicator())),
      error: (e, _) => Center(
        child: Text('$e', style: TextStyle(color: t.accentDanger, fontSize: 12)),
      ),
      data: (info) => ListView(
        padding: const EdgeInsets.all(14),
        children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: t.accentPqcBadge.withValues(alpha: 0.14),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(color: t.accentPqcBadge.withValues(alpha: 0.4)),
            ),
            child: Text(
              s.t('home.groupEpochLabel', {'epoch': info.epoch, 'count': info.members.length}),
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w700,
                color: t.accentPqcBadge,
              ),
            ),
          ),
          const SizedBox(height: 10),
          MiuixSwitchPreference(
            title: s.t('home.groupRelayToggleTitle'),
            summary: s.t('home.groupRelayToggleSummary'),
            value: info.relayEnabled,
            onChanged: (enabled) async {
              await widget.onGroupToggleRelay(enabled);
            },
          ),
          const SizedBox(height: 14),
          Text(
            s.t('home.groupAnnouncementTitle'),
            style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700, color: t.textPrimary),
          ),
          const SizedBox(height: 6),
          MiuixTextField(
            controller: _announcementCtrl,
            label: s.t('home.groupAnnouncementHint'), useLabelAsPlaceholder: true,
            maxLines: 3,
          ),
          const SizedBox(height: 8),
          Align(
            alignment: Alignment.centerRight,
            child: EchoActionButton(
              label: s.t('home.groupAnnouncementSave'),
                                          onPressed: () async {
                await widget.onGroupUpdateAnnouncement(_announcementCtrl.text);
              },
            ),
          ),
          const SizedBox(height: 14),
          Text(
            s.t('home.groupMembersTitle'),
            style: TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700, color: t.textPrimary),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: MiuixTextField(
                  controller: _addMemberCtrl,
                  label: s.t('home.groupAddMemberHint'), useLabelAsPlaceholder: true,
                ),
              ),
              const SizedBox(width: 6),
              EchoActionButton(
                label: s.t('home.groupAddMemberBtn'),
                primary: true,
                                onPressed: () async {
                  final id = _addMemberCtrl.text.trim();
                  if (id.isEmpty) return;
                  await widget.onGroupAddMember(id);
                  _addMemberCtrl.clear();
                },
              ),
            ],
          ),
          const SizedBox(height: 10),
          for (final member in info.members)
            Container(
              margin: const EdgeInsets.only(bottom: 6),
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
              decoration: BoxDecoration(
                color: t.surfaceBgPrimary.withValues(alpha: 0.6),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: t.borderSubtle),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      member,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(fontSize: 12, color: t.textPrimary),
                    ),
                  ),
                  if (member != widget.accountId)
                    InkWell(
                      onTap: () => widget.onGroupRemoveMember(member),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                        child: Text(
                          s.t('home.groupRemoveBtn'),
                          style: TextStyle(
                            fontSize: 11,
                            fontWeight: FontWeight.w600,
                            color: t.accentDanger,
                          ),
                        ),
                      ),
                    ),
                ],
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildFindTab() {
    final q = _inChatQueryCtrl.text.trim().toLowerCase();
    final matched = q.isEmpty
        ? const <MessageView>[]
        : widget.messages.where((m) => m.body.toLowerCase().contains(q)).toList();

    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.all(12),
          child: MiuixTextField(
            controller: _inChatQueryCtrl,
            label: widget.strings.t('home.detailInChatSearchHint'), useLabelAsPlaceholder: true,
            onChanged: (_) => setState(() {}),
          ),
        ),
        Expanded(
          child: ListView.separated(
            padding: const EdgeInsets.symmetric(horizontal: 12),
            itemCount: matched.length,
            separatorBuilder: (_, _) => Divider(height: 1, color: widget.tokens.borderSubtle),
            itemBuilder: (_, idx) {
              final m = matched[matched.length - 1 - idx];
              return ListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                title: Text(
                  m.senderName,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: widget.tokens.textPrimary,
                  ),
                ),
                subtitle: Text(
                  m.body,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(fontSize: 11.5, color: widget.tokens.textSecondary),
                ),
                onTap: () => widget.onJumpToMessage(m.msgId),
              );
            },
          ),
        ),
      ],
    );
  }
}
