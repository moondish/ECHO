import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../application/models.dart';
import '../../application/providers.dart';
import '../../infrastructure/platform/platform_services.dart';
import '../theme/echo_theme_tokens.dart';

/// Four-Dimensional Multi-Select Cryptographic Quiz Sheet (`PLAN_v2.1.md` §4.1 / `WP-7B`).
///
/// Users freely check `1..=4` algorithms independently in KEM, SIG, AEAD (reorderable onion
/// order), and KDF (reorderable chain order), with 4 shortcut templates, live cost & security
/// indicator dashboard, and an explicit anti-downgrade confirmation gate.
class CryptoQuizSheet extends ConsumerStatefulWidget {
  const CryptoQuizSheet({
    super.key,
    required this.initialPolicy,
    required this.tokens,
    required this.onApply,
  });

  final MultiSelectPolicyView initialPolicy;
  final EchoThemeTokens tokens;
  final Future<void> Function(MultiSelectPolicyView policy, bool dualSignedApproved) onApply;

  @override
  ConsumerState<CryptoQuizSheet> createState() => _CryptoQuizSheetState();
}

class _CryptoQuizSheetState extends ConsumerState<CryptoQuizSheet> {
  late MultiSelectPolicyView _draft;
  bool _saving = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _draft = widget.initialPolicy;
  }

  void _toggleKem(int id, bool checked) {
    final next = List<int>.from(_draft.kemAlgs);
    if (checked) {
      if (next.length >= 4 || next.contains(id)) return;
      next.add(id);
      next.sort();
    } else {
      if (next.length <= 1) return;
      next.remove(id);
    }
    setState(() => _draft = _draft.copyWith(kemAlgs: next));
  }

  void _toggleSig(int id, bool checked) {
    final next = List<int>.from(_draft.sigAlgs);
    if (checked) {
      if (next.length >= 4 || next.contains(id)) return;
      next.add(id);
      next.sort();
    } else {
      if (next.length <= 1) return;
      next.remove(id);
    }
    setState(() => _draft = _draft.copyWith(sigAlgs: next));
  }

  void _toggleAead(int id, bool checked) {
    final next = List<int>.from(_draft.aeadAlgs);
    if (checked) {
      if (next.length >= 4 || next.contains(id)) return;
      next.add(id);
    } else {
      if (next.length <= 1) return;
      next.remove(id);
    }
    setState(() => _draft = _draft.copyWith(aeadAlgs: next));
  }

  void _moveAead(int index, int delta) {
    final target = index + delta;
    if (target < 0 || target >= _draft.aeadAlgs.length) return;
    final next = List<int>.from(_draft.aeadAlgs);
    final item = next.removeAt(index);
    next.insert(target, item);
    setState(() => _draft = _draft.copyWith(aeadAlgs: next));
  }

  void _toggleKdf(int id, bool checked) {
    final next = List<int>.from(_draft.kdfAlgs);
    if (checked) {
      if (next.length >= 4 || next.contains(id)) return;
      next.add(id);
    } else {
      if (next.length <= 1) return;
      next.remove(id);
    }
    setState(() => _draft = _draft.copyWith(kdfAlgs: next));
  }

  Future<void> _submit() async {
    final s = ref.read(stringsProvider);
    final isDowngrade = widget.initialPolicy.isDowngradeTo(_draft);
    var approved = false;
    if (isDowngrade) {
      final confirmed = await EchoPlatformServices.requestPresenceConfirmation(
        s.t('crypto.downgradeConfirm'),
        context: context,
        confirmLabel: s.t('common.confirm'),
        cancelLabel: s.t('common.cancel'),
      );
      if (!confirmed) return;
      approved = true;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      await widget.onApply(_draft, approved);
      if (mounted) Navigator.of(context).pop();
    } on Object catch (e) {
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = ref.watch(stringsProvider);
    final cost = _draft.estimateCost();
    final isDowngrade = widget.initialPolicy.isDowngradeTo(_draft);
    final tierLabel = switch (cost.securityTier) {
      SecurityTierView.classicalOnly => s.t('crypto.tierClassical'),
      SecurityTierView.standardPqcHybrid => s.t('crypto.tierHybrid'),
      SecurityTierView.multiHeterogeneousPqc => s.t('crypto.tierMultiPqc'),
    };

    return SingleChildScrollView(
      padding: const EdgeInsets.all(20),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          MiuixText(s.t('crypto.title'), style: MiuixTheme.of(context).textStyles.title3),
          const SizedBox(height: 6),
          MiuixText(
            s.t('crypto.subtitle'),
            style: TextStyle(color: widget.tokens.textSecondary, fontSize: 13),
          ),
          const SizedBox(height: 14),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              MiuixTextButton(
                s.t('crypto.tplCompact'),
                onPressed: () => setState(
                  () => _draft = MultiSelectPolicyView.fromTemplate(CryptoTemplateKind.compact),
                ),
              ),
              MiuixTextButton(
                s.t('crypto.tplBalanced'),
                onPressed: () => setState(
                  () => _draft = MultiSelectPolicyView.fromTemplate(CryptoTemplateKind.balanced),
                ),
              ),
              MiuixTextButton(
                s.t('crypto.tplFortress'),
                onPressed: () => setState(
                  () => _draft = MultiSelectPolicyView.fromTemplate(CryptoTemplateKind.fortress),
                ),
              ),
              MiuixTextButton(
                s.t('crypto.tplHeterogeneous'),
                onPressed: () => setState(
                  () => _draft =
                      MultiSelectPolicyView.fromTemplate(CryptoTemplateKind.heterogeneous),
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          MiuixCard(
            cornerRadius: 16,
            insideMargin: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                MiuixText(
                  s.t('crypto.dashboardTitle', {'tier': tierLabel}),
                  style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 14),
                ),
                const SizedBox(height: 6),
                MiuixText(
                  s.t('crypto.dashboardStats', {
                    'kb': (cost.handshakeBytes / 1024).toStringAsFixed(1),
                    'tag': cost.messageOverheadBytes,
                    'ms': cost.estimatedMsgMs.toStringAsFixed(2),
                  }),
                  style: TextStyle(color: widget.tokens.textSecondary, fontSize: 12),
                ),
                if (isDowngrade) ...[
                  const SizedBox(height: 8),
                  MiuixText(
                    s.t('crypto.downgradeWarning'),
                    style: TextStyle(color: widget.tokens.accentDanger, fontSize: 12),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 16),
          MiuixSmallTitle(s.t('crypto.groupKem')),
          MiuixCard(
            cornerRadius: 16,
            child: Column(
              children: [
                for (final opt in EchoAlgCatalog.kems)
                  MiuixCheckboxPreference(
                    title: opt.name,
                    summary:
                        '${opt.family} · ${s.t('crypto.handshakeEst', {'bytes': opt.handshakeBytes})}',
                    value: _draft.kemAlgs.contains(opt.id),
                    enabled: opt.implementedInBuild,
                    onChanged: opt.implementedInBuild ? (v) => _toggleKem(opt.id, v) : null,
                  ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          MiuixSmallTitle(s.t('crypto.groupSig')),
          MiuixCard(
            cornerRadius: 16,
            child: Column(
              children: [
                for (final opt in EchoAlgCatalog.sigs)
                  MiuixCheckboxPreference(
                    title: opt.name,
                    summary: opt.family,
                    value: _draft.sigAlgs.contains(opt.id),
                    enabled: opt.implementedInBuild,
                    onChanged: opt.implementedInBuild ? (v) => _toggleSig(opt.id, v) : null,
                  ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          MiuixSmallTitle(s.t('crypto.groupAead')),
          MiuixCard(
            cornerRadius: 16,
            child: Column(
              children: [
                for (final opt in EchoAlgCatalog.aeads)
                  MiuixCheckboxPreference(
                    title: opt.name,
                    summary: _draft.aeadAlgs.contains(opt.id)
                        ? '${opt.family} · ${s.t('crypto.layerIndex', {'n': _draft.aeadAlgs.indexOf(opt.id) + 1})}'
                        : opt.family,
                    value: _draft.aeadAlgs.contains(opt.id),
                    endActions: _draft.aeadAlgs.contains(opt.id) && _draft.aeadAlgs.length > 1
                        ? [
                            MiuixIconButton(
                              onPressed: () => _moveAead(_draft.aeadAlgs.indexOf(opt.id), -1),
                              child: const Icon(Icons.arrow_upward, size: 16),
                            ),
                            MiuixIconButton(
                              onPressed: () => _moveAead(_draft.aeadAlgs.indexOf(opt.id), 1),
                              child: const Icon(Icons.arrow_downward, size: 16),
                            ),
                          ]
                        : null,
                    onChanged: (v) => _toggleAead(opt.id, v),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          MiuixSmallTitle(s.t('crypto.groupKdf')),
          MiuixCard(
            cornerRadius: 16,
            child: Column(
              children: [
                for (final opt in EchoAlgCatalog.kdfs)
                  MiuixCheckboxPreference(
                    title: opt.name,
                    summary: opt.family,
                    value: _draft.kdfAlgs.contains(opt.id),
                    onChanged: (v) => _toggleKdf(opt.id, v),
                  ),
              ],
            ),
          ),
          if (_error != null) ...[
            const SizedBox(height: 12),
            MiuixText(_error!, style: TextStyle(color: widget.tokens.accentDanger)),
          ],
          const SizedBox(height: 18),
          MiuixTextButton(
            _saving
                ? s.t('crypto.applying')
                : (isDowngrade ? s.t('crypto.applyDowngrade') : s.t('crypto.apply')),
            colors: MiuixButtonDefaults.buttonColorsPrimary(context),
            onPressed: _saving ? null : _submit,
          ),
        ],
      ),
    );
  }
}
