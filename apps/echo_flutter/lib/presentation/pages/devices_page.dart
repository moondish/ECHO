import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../application/models.dart';
import '../../application/providers.dart';
import '../../infrastructure/platform/platform_services.dart';

/// Multi-Device Management, QR Pairing & Remote Revocation Page (`WP-7B` / PLAN §5.3–§5.4).
class DevicesPage extends ConsumerStatefulWidget {
  const DevicesPage({super.key, required this.accountId});

  final String accountId;

  @override
  ConsumerState<DevicesPage> createState() => _DevicesPageState();
}

class _DevicesPageState extends ConsumerState<DevicesPage> {
  List<DeviceSummary> _devices = const [];
  String? _qrOffer;
  String? _approveStatus;
  final _approveUriCtrl = TextEditingController();
  bool _loading = true;

  @override
  void dispose() {
    _approveUriCtrl.dispose();
    super.dispose();
  }

  @override
  void initState() {
    super.initState();
    _reload();
  }

  Future<void> _reload() async {
    final list = await ref.read(echoApiProvider).listDevices(widget.accountId);
    if (mounted) {
      setState(() {
        _devices = list;
        _loading = false;
      });
    }
  }

  Future<void> _generateQr() async {
    final s = ref.read(stringsProvider);
    final confirmed = await EchoPlatformServices.requestPresenceConfirmation(
      s.t('devices.qrConfirm'),
      context: context,
      confirmLabel: s.t('common.confirm'),
      cancelLabel: s.t('common.cancel'),
    );
    if (!confirmed) return;
    final offer = await ref.read(echoApiProvider).createQrPairingOffer(widget.accountId);
    if (mounted) setState(() => _qrOffer = offer);
  }

  Future<void> _approvePairing() async {
    final uri = _approveUriCtrl.text.trim();
    if (uri.isEmpty) return;
    final s = ref.read(stringsProvider);
    final confirmed = await EchoPlatformServices.requestPresenceConfirmation(
      s.t('devices.qrConfirm'),
      context: context,
      confirmLabel: s.t('common.confirm'),
      cancelLabel: s.t('common.cancel'),
    );
    if (!confirmed) return;
    try {
      final res = await ref.read(echoApiProvider).approveQrPairing(widget.accountId, uri);
      _approveUriCtrl.clear();
      await _reload();
      if (mounted) {
        setState(
          () => _approveStatus = s.t('devices.approveSuccess', {
            'sas': res.sasWords6.join(' · '),
          }),
        );
      }
    } on Object catch (e) {
      if (mounted) setState(() => _approveStatus = e.toString());
    }
  }

  Future<void> _revoke(DeviceSummary device) async {
    final s = ref.read(stringsProvider);
    final confirmed = await EchoPlatformServices.requestPresenceConfirmation(
      s.t('devices.revokeConfirm', {'name': device.deviceName}),
      context: context,
      confirmLabel: s.t('common.confirm'),
      cancelLabel: s.t('common.cancel'),
    );
    if (!confirmed) return;
    await ref.read(echoApiProvider).revokeDevice(widget.accountId, device.deviceId);
    await _reload();
  }

  @override
  Widget build(BuildContext context) {
    final tokens = ref.watch(activeThemeTokensProvider);
    final s = ref.watch(stringsProvider);

    return MiuixScaffold(
      topBar: MiuixSmallTopAppBar(
        title: s.t('devices.title'),
        navigationIcon: MiuixIconButton(
          onPressed: () => Navigator.of(context).maybePop(),
          child: const Icon(Icons.arrow_back),
        ),
      ),
      content: (padding) => ListView(
        padding: padding + const EdgeInsets.all(16),
        children: [
          MiuixCard(
            cornerRadius: 16,
            insideMargin: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                MiuixText(
                  s.t('devices.qrTitle'),
                  style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 15),
                ),
                const SizedBox(height: 6),
                MiuixText(
                  s.t('devices.qrDesc'),
                  style: TextStyle(color: tokens.textSecondary, fontSize: 12),
                ),
                const SizedBox(height: 12),
                MiuixTextButton(
                  s.t('devices.qrButton'),
                  colors: MiuixButtonDefaults.buttonColorsPrimary(context),
                  onPressed: _generateQr,
                ),
                if (_qrOffer != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: tokens.surfaceBgPrimary,
                      borderRadius: BorderRadius.circular(12),
                      border: Border.all(color: tokens.borderSubtle),
                    ),
                    child: SelectableText(
                      _qrOffer!,
                      style: TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 12,
                        color: tokens.accentPqcBadge,
                      ),
                    ),
                  ),
                ],
                const SizedBox(height: 14),
                MiuixTextField(
                  controller: _approveUriCtrl,
                  useLabelAsPlaceholder: true,
                  label: s.t('devices.approveUriLabel'),
                  singleLine: true,
                ),
                const SizedBox(height: 8),
                MiuixTextButton(
                  s.t('devices.approveButton'),
                  onPressed: _approvePairing,
                ),
                if (_approveStatus != null) ...[
                  const SizedBox(height: 8),
                  MiuixText(
                    _approveStatus!,
                    style: TextStyle(fontSize: 12, color: tokens.accentPqcBadge),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 18),
          MiuixSmallTitle(s.t('devices.listTitle', {'accountId': widget.accountId})),
          if (_loading)
            const MiuixLinearProgressIndicator()
          else
            MiuixCard(
              cornerRadius: 16,
              child: Column(
                children: [
                  for (final dev in _devices)
                    ListTile(
                      title: MiuixText(
                        '${dev.deviceName}${dev.isCurrent ? " ${s.t('devices.currentTag')}" : ""}',
                        style: const TextStyle(fontWeight: FontWeight.w600),
                      ),
                      subtitle: MiuixText(
                        '${dev.platform} · ${dev.routeBadge} · ${s.t('devices.fingerprint')} ${dev.fingerprint} · ${dev.lastSeenLabel}',
                        style: TextStyle(color: tokens.textSecondary, fontSize: 12),
                      ),
                      trailing: dev.isCurrent
                          ? null
                          : MiuixTextButton(
                              s.t('common.revoke'),
                              onPressed: () => _revoke(dev),
                            ),
                    ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}
