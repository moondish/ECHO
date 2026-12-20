import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../application/providers.dart';
import '../widgets/echo_action_button.dart';
import '../widgets/window_controls_bar.dart';

/// Production WASM Sandbox Mod Manager backed by `libecho_wasm_runtime` (`WasmModSandbox`).
/// Enforces ABI v2, <= 16 MiB memory ceilings, CPU Fuel budgets, and whitelisted slash commands.
class WasmModsPage extends ConsumerStatefulWidget {
  const WasmModsPage({super.key, required this.accountId});

  final String accountId;

  @override
  ConsumerState<WasmModsPage> createState() => _WasmModsPageState();
}

class _WasmModsPageState extends ConsumerState<WasmModsPage> {
  final _manifestCtrl = TextEditingController();
  String? _feedback;
  bool _isError = false;
  bool _busy = false;

  static const String _sampleManifest = '''
{
  "id": "org.example.mod.standup",
  "name": "Daily Standup Helper",
  "version": "1.0.0",
  "abi_version": 2,
  "limits": { "max_memory_mib": 4, "fuel_per_invocation": 50000 },
  "permissions": {
    "slash_commands": ["/standup"],
    "custom_card_types": ["org.echo.card.text.v1"],
    "composer_transform": false
  }
}''';

  @override
  void dispose() {
    _manifestCtrl.dispose();
    super.dispose();
  }

  Future<void> _installMod() async {
    final raw = _manifestCtrl.text.trim();
    if (raw.isEmpty) return;
    final s = ref.read(stringsProvider);
    setState(() {
      _busy = true;
      _feedback = null;
    });
    try {
      final mod = await ref.read(echoApiProvider).installWasmMod(widget.accountId, raw);
      ref.invalidate(wasmModsProvider);
      _manifestCtrl.clear();
      if (!mounted) return;
      setState(() {
        _feedback = s.t('mods.installedOk', {'name': mod.name});
        _isError = false;
        _busy = false;
      });
    } on Object catch (e) {
      if (!mounted) return;
      setState(() {
        _feedback = e.toString();
        _isError = true;
        _busy = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final tokens = ref.watch(activeThemeTokensProvider);
    final prefs = ref.watch(uiPrefsProvider);
    final s = ref.watch(stringsProvider);
    final modsAsync = ref.watch(wasmModsProvider);

    return MiuixScaffold(
      containerColor: tokens.surfaceBgPrimary,
      topBar: MiuixSmallTopAppBar(
        title: s.t('mods.title'),
        navigationIcon: MiuixIconButton(
          onPressed: () => Navigator.of(context).maybePop(),
          child: const Icon(Icons.arrow_back),
        ),
        actions: [
          EchoWindowControlsRow(tokens: tokens),
        ],
      ),
      content: (padding) => ListView(
        padding: padding.add(const EdgeInsets.all(20)),
        children: [
          MiuixText(
            s.t('mods.subtitle'),
            style: TextStyle(fontSize: 12.5, color: tokens.textSecondary),
          ),
          const SizedBox(height: 14),
          MiuixSmallTitle(s.t('mods.installedTitle')),
          modsAsync.when(
            loading: () => const Padding(
              padding: EdgeInsets.all(16),
              child: MiuixLinearProgressIndicator(),
            ),
            error: (e, _) => MiuixText(
              '$e',
              style: TextStyle(color: tokens.accentDanger, fontSize: 12.5),
            ),
            data: (mods) => MiuixCard(
              cornerRadius: prefs.componentCornerRadius,
              child: Column(
                children: [
                  for (var i = 0; i < mods.length; i++) ...[
                    if (i > 0) Divider(height: 1, color: tokens.borderSubtle),
                    Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
                      child: Row(
                        children: [
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Row(
                                  children: [
                                    Text(
                                      '${mods[i].name} v${mods[i].version}',
                                      style: TextStyle(
                                        fontSize: 13.5,
                                        fontWeight: FontWeight.w700,
                                        color: tokens.textPrimary,
                                      ),
                                    ),
                                    const SizedBox(width: 8),
                                    Container(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 6,
                                        vertical: 2,
                                      ),
                                      decoration: BoxDecoration(
                                        color: tokens.accentPrimary.withValues(alpha: 0.16),
                                        borderRadius: BorderRadius.circular(6),
                                      ),
                                      child: Text(
                                        mods[i].builtIn
                                            ? s.t('mods.builtInBadge')
                                            : s.t('mods.customBadge'),
                                        style: TextStyle(
                                          fontSize: 10.5,
                                          fontWeight: FontWeight.w600,
                                          color: tokens.accentPrimary,
                                        ),
                                      ),
                                    ),
                                  ],
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  mods[i].id,
                                  style: TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize: 11,
                                    color: tokens.textSecondary,
                                  ),
                                ),
                                const SizedBox(height: 4),
                                Text(
                                  s.t('mods.quotaMeta', {
                                    'mem': mods[i].maxMemoryMib,
                                    'fuel': mods[i].fuelPerInvocation,
                                    'cmds': mods[i].slashCommands.join(', '),
                                  }),
                                  style: TextStyle(fontSize: 11.5, color: tokens.textSecondary),
                                ),
                              ],
                            ),
                          ),
                          const SizedBox(width: 8),
                          Switch(
                            value: mods[i].enabled,
                            onChanged: (val) async {
                              await ref.read(echoApiProvider).toggleWasmMod(
                                    widget.accountId,
                                    mods[i].id,
                                    enabled: val,
                                  );
                              ref.invalidate(wasmModsProvider);
                            },
                          ),
                          if (!mods[i].builtIn) ...[
                            const SizedBox(width: 6),
                            EchoActionButton(
                              label: s.t('mods.removeBtn'),
                              danger: true,
                                                            onPressed: () async {
                                await ref
                                    .read(echoApiProvider)
                                    .removeWasmMod(widget.accountId, mods[i].id);
                                ref.invalidate(wasmModsProvider);
                              },
                            ),
                          ],
                        ],
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ),
          const SizedBox(height: 18),
          MiuixSmallTitle(s.t('mods.installTitle')),
          MiuixCard(
            cornerRadius: prefs.componentCornerRadius,
            insideMargin: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                MiuixTextField(
                  controller: _manifestCtrl,
                  label: s.t('mods.installHint'), useLabelAsPlaceholder: true,
                  minLines: 5,
                  maxLines: 10,
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    EchoActionButton(
                      label: s.t('mods.installBtn'),
                      primary: true,
                                            onPressed: _busy ? null : _installMod,
                    ),
                    const SizedBox(width: 8),
                    EchoActionButton(
                      label: s.t('mods.fillTemplateBtn'),
                      onPressed: () => setState(() => _manifestCtrl.text = _sampleManifest),
                    ),
                  ],
                ),
                if (_feedback != null) ...[
                  const SizedBox(height: 8),
                  MiuixText(
                    _feedback!,
                    style: TextStyle(
                      fontSize: 12,
                      color: _isError ? tokens.accentDanger : tokens.accentPqcBadge,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}
