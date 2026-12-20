import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'echo_action_button.dart';

import '../../application/echo_api.dart';
import '../../application/models.dart';
import '../../infrastructure/i18n/lang_pack_store.dart';
import '../theme/echo_theme_tokens.dart';

/// Opens the local encrypted SQLCipher FTS5 global search modal (`Ctrl+K`).
Future<void> showGlobalSearchDialog({
  required BuildContext context,
  required EchoApi api,
  required String accountId,
  required List<ConversationSummary> conversations,
  required EchoThemeTokens tokens,
  required EchoStrings strings,
  required void Function(String conversationId) onSelectConversation,
}) async {
  final queryCtrl = TextEditingController();
  var hits = <SearchHitView>[];
  var searching = false;
  var searchedOnce = false;

  await showDialog<void>(
    context: context,
    builder: (ctx) => StatefulBuilder(
      builder: (ctx, setDialogState) {
        Future<void> runSearch(String q) async {
          final trimmed = q.trim();
          if (trimmed.isEmpty) {
            setDialogState(() {
              hits = const [];
              searchedOnce = false;
            });
            return;
          }
          setDialogState(() => searching = true);
          try {
            final res = await api.searchMessages(accountId, trimmed);
            if (ctx.mounted) {
              setDialogState(() {
                hits = res;
                searching = false;
                searchedOnce = true;
              });
            }
          } on Object {
            if (ctx.mounted) {
              setDialogState(() {
                hits = const [];
                searching = false;
                searchedOnce = true;
              });
            }
          }
        }

        return AlertDialog(
          backgroundColor: tokens.surfaceBgSidebar,
          title: Text(strings.t('home.globalSearchTitle')),
          content: SizedBox(
            width: 520,
            height: 390,
            child: Column(
              children: [
                Row(
                  children: [
                    Expanded(
                      child: MiuixTextField(
                        controller: queryCtrl,
                        label: strings.t('home.globalSearchHint'), useLabelAsPlaceholder: true,
                        onSubmitted: runSearch,
                      ),
                    ),
                    const SizedBox(width: 8),
                    EchoActionButton(
                      label: strings.t('common.search'),
                      primary: true,
                                            onPressed: () => runSearch(queryCtrl.text),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Expanded(
                  child: searching
                      ? const Center(child: SizedBox(width: 120, child: MiuixLinearProgressIndicator()))
                      : !searchedOnce
                          ? Center(
                              child: Text(
                                strings.t('home.globalSearchHint'),
                                style: TextStyle(color: tokens.textSecondary, fontSize: 13),
                              ),
                            )
                          : hits.isEmpty
                              ? Center(
                                  child: Text(
                                    strings.t('home.globalSearchEmpty'),
                                    style: TextStyle(color: tokens.textSecondary, fontSize: 13),
                                  ),
                                )
                              : ListView.separated(
                                  itemCount: hits.length,
                                  separatorBuilder: (_, _) =>
                                      Divider(height: 1, color: tokens.borderSubtle),
                                  itemBuilder: (_, idx) {
                                    final hit = hits[idx];
                                    final convTitle = conversations
                                            .where((c) => c.id == hit.conversationId)
                                            .map((c) => c.title)
                                            .firstOrNull ??
                                        hit.conversationId;
                                    return ListTile(
                                      dense: true,
                                      title: Text(
                                        convTitle,
                                        style: TextStyle(
                                          fontWeight: FontWeight.w600,
                                          color: tokens.textPrimary,
                                          fontSize: 13,
                                        ),
                                      ),
                                      subtitle: Text(
                                        hit.body,
                                        maxLines: 2,
                                        overflow: TextOverflow.ellipsis,
                                        style: TextStyle(color: tokens.textSecondary, fontSize: 12),
                                      ),
                                      onTap: () {
                                        Navigator.of(ctx).pop();
                                        onSelectConversation(hit.conversationId);
                                      },
                                    );
                                  },
                                ),
                ),
              ],
            ),
          ),
          actions: [
            EchoActionButton(
              label: strings.t('common.close'),
                                          onPressed: () => Navigator.of(ctx).pop(),
            ),
          ],
        );
      },
    ),
  );
  queryCtrl.dispose();
}

/// Opens a modal to choose the destination conversation for forwarding a message.
Future<ConversationSummary?> showForwardMessageDialog({
  required BuildContext context,
  required List<ConversationSummary> conversations,
  required EchoThemeTokens tokens,
  required EchoStrings strings,
}) async {
  return showDialog<ConversationSummary>(
    context: context,
    builder: (ctx) => AlertDialog(
      backgroundColor: tokens.surfaceBgSidebar,
      title: Text(strings.t('home.forwardTitle')),
      content: SizedBox(
        width: 400,
        height: 320,
        child: ListView.separated(
          itemCount: conversations.length,
          separatorBuilder: (_, _) => Divider(height: 1, color: tokens.borderSubtle),
          itemBuilder: (_, i) {
            final conv = conversations[i];
            return ListTile(
              dense: true,
              title: Text(
                conv.title,
                style: TextStyle(
                  color: tokens.textPrimary,
                  fontWeight: FontWeight.w600,
                  fontSize: 13,
                ),
              ),
              subtitle: Text(
                conv.peerId.isEmpty ? conv.folder : conv.peerId,
                style: TextStyle(color: tokens.textSecondary, fontSize: 11),
              ),
              onTap: () => Navigator.of(ctx).pop(conv),
            );
          },
        ),
      ),
      actions: [
        EchoActionButton(
          label: strings.t('common.cancel'),
                              onPressed: () => Navigator.of(ctx).pop(),
        ),
      ],
    ),
  );
}

/// Opens a generic, dynamic modal to invoke ANY enabled WASM mod slash command
/// (`/poll`, `/todo`, `/meet`, `/calc`, `/roll`, or custom installed mods).
Future<String?> showWasmModCommandDialog({
  required BuildContext context,
  required WasmModView mod,
  required String command,
  required EchoThemeTokens tokens,
  required EchoStrings strings,
}) async {
  final argsCtrl = TextEditingController();
  final usageHint = switch (command) {
    '/poll' => strings.t('home.modHintPoll'),
    '/todo' => strings.t('home.modHintTodo'),
    '/meet' => strings.t('home.modHintMeet'),
    '/calc' => strings.t('home.modHintCalc'),
    '/roll' => strings.t('home.modHintRoll'),
    _ => strings.t('home.modHintCustom'),
  };

  final result = await showDialog<String>(
    context: context,
    builder: (ctx) => AlertDialog(
      backgroundColor: tokens.surfaceBgSidebar,
      title: Text(strings.t('home.modCmdDialogTitle', {'name': mod.name, 'cmd': command})),
      content: SizedBox(
        width: 480,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              usageHint,
              style: TextStyle(fontSize: 12, color: tokens.textSecondary),
            ),
            const SizedBox(height: 10),
            MiuixTextField(
              controller: argsCtrl,
              label: strings.t('home.modCmdArgsHint'),
              useLabelAsPlaceholder: true,
              autofocus: true,
              onSubmitted: (v) {
                final trimmed = v.trim();
                if (trimmed.isEmpty && command != '/roll') return;
                Navigator.of(ctx).pop(trimmed);
              },
            ),
          ],
        ),
      ),
      actions: [
        EchoActionButton(
          label: strings.t('common.cancel'),
          onPressed: () => Navigator.of(ctx).pop(),
        ),
        EchoActionButton(
          label: strings.t('home.modCmdSend'),
          primary: true,
          onPressed: () {
            final trimmed = argsCtrl.text.trim();
            if (trimmed.isEmpty && command != '/roll') return;
            Navigator.of(ctx).pop(trimmed);
          },
        ),
      ],
    ),
  );
  argsCtrl.dispose();
  return result;
}
