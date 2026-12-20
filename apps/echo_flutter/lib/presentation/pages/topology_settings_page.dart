import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../application/models.dart';
import '../../application/providers.dart';
import '../../infrastructure/platform/platform_services.dart';
import '../widgets/topology_graph_canvas.dart';
import '../widgets/window_controls_bar.dart';

/// Adaptive Overlay Routing, Live Vector Topology Canvas & Power Collaboration Page (`WP-7B` / PLAN §7.3.4 & §7.4).
class TopologySettingsPage extends ConsumerWidget {
  const TopologySettingsPage({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final tokens = ref.watch(activeThemeTokensProvider);
    final s = ref.watch(stringsProvider);
    final topologyMode = ref.watch(topologyPolicyProvider);
    final powerTier = ref.watch(powerPolicyProvider);
    final routeAsync = ref.watch(routeStatusProvider);
    final graphAsync = ref.watch(topologyGraphProvider);
    final api = ref.read(echoApiProvider);

    return MiuixScaffold(
      topBar: MiuixSmallTopAppBar(
        title: s.t('topology.title'),
        navigationIcon: MiuixIconButton(
          onPressed: () => Navigator.of(context).maybePop(),
          child: const Icon(Icons.arrow_back),
        ),
        actions: [
          Tooltip(
            message: s.t('topology.refreshCanvas'),
            child: MiuixIconButton(
              onPressed: () {
                ref.invalidate(topologyGraphProvider);
                ref.invalidate(routeStatusProvider);
              },
              child: Icon(Icons.refresh, size: 18, color: tokens.textSecondary),
            ),
          ),
          EchoWindowControlsRow(tokens: tokens),
        ],
      ),
      content: (padding) => ListView(
        padding: padding + const EdgeInsets.all(16),
        children: [
          MiuixSmallTitle(s.t('topology.sectionCanvas')),
          MiuixCard(
            cornerRadius: 16,
            insideMargin: const EdgeInsets.all(14),
            child: graphAsync.when(
              data: (graph) {
                if (graph == null) {
                  return MiuixText(
                    s.t('topology.canvasEmpty'),
                    style: TextStyle(fontSize: 12.5, color: tokens.textSecondary),
                  );
                }
                return TopologyGraphCanvas(graph: graph, tokens: tokens, strings: s);
              },
              loading: () => const MiuixLinearProgressIndicator(),
              error: (e, _) => MiuixText(s.t('topology.loadError', {'error': '$e'})),
            ),
          ),
          const SizedBox(height: 18),
          MiuixSmallTitle(s.t('topology.sectionLive')),
          routeAsync.when(
            data: (status) => MiuixCard(
              cornerRadius: 16,
              insideMargin: const EdgeInsets.all(16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  MiuixText(
                    s.t('topology.currentLink', {
                      'label': status.badgeLabel,
                      'rtt': status.rttMs,
                    }),
                    style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 15),
                  ),
                  const SizedBox(height: 8),
                  MiuixText(
                    s.t('topology.path', {'path': status.pathHops.join(' -> ')}),
                    style: TextStyle(color: tokens.accentPrimary, fontSize: 13),
                  ),
                  const SizedBox(height: 6),
                  MiuixText(
                    s.t('topology.natInfo', {
                      'nat': status.natType,
                      'ipv6': status.ipv6Available
                          ? s.t('topology.available')
                          : s.t('topology.unavailable'),
                    }),
                    style: TextStyle(color: tokens.textSecondary, fontSize: 12),
                  ),
                  const SizedBox(height: 4),
                  MiuixText(
                    s.t('topology.clusterInfo', {
                      'id': status.clusterId,
                      'role': status.isClusterGateway
                          ? s.t('topology.clusterGw')
                          : s.t('topology.clusterMember'),
                      'tree': status.treeRole,
                    }),
                    style: TextStyle(color: tokens.textSecondary, fontSize: 12),
                  ),
                  const SizedBox(height: 4),
                  MiuixText(
                    s.t('topology.forwarded', {
                      'mib': (status.forwardedBytes / (1024 * 1024)).toStringAsFixed(2),
                    }),
                    style: TextStyle(color: tokens.accentPqcBadge, fontSize: 12),
                  ),
                ],
              ),
            ),
            loading: () => const MiuixLinearProgressIndicator(),
            error: (e, _) => MiuixText(s.t('topology.loadError', {'error': '$e'})),
          ),
          const SizedBox(height: 18),
          MiuixSmallTitle(s.t('topology.sectionPolicy')),
          MiuixCard(
            cornerRadius: 16,
            child: Column(
              children: [
                for (final entry in <(TopologyPolicyMode, String, String)>[
                  (
                    TopologyPolicyMode.auto,
                    s.t('topology.policyAutoTitle'),
                    s.t('topology.policyAutoSummary'),
                  ),
                  (
                    TopologyPolicyMode.preferDirect,
                    s.t('topology.policyDirectTitle'),
                    s.t('topology.policyDirectSummary'),
                  ),
                  (
                    TopologyPolicyMode.meshMultiHop,
                    s.t('topology.policyMeshTitle'),
                    s.t('topology.policyMeshSummary'),
                  ),
                  (
                    TopologyPolicyMode.tree,
                    s.t('topology.policyTreeTitle'),
                    s.t('topology.policyTreeSummary'),
                  ),
                  (
                    TopologyPolicyMode.hybrid,
                    s.t('topology.policyHybridTitle'),
                    s.t('topology.policyHybridSummary'),
                  ),
                ])
                  MiuixCheckboxPreference(
                    title: entry.$2,
                    summary: entry.$3,
                    value: topologyMode == entry.$1,
                    onChanged: (selected) async {
                      if (!selected) return;
                      ref.read(topologyPolicyProvider.notifier).state = entry.$1;
                      await api.setTopologyPolicy(entry.$1);
                      ref.invalidate(topologyGraphProvider);
                    },
                  ),
              ],
            ),
          ),
          const SizedBox(height: 18),
          MiuixSmallTitle(s.t('topology.sectionPower')),
          MiuixCard(
            cornerRadius: 16,
            child: Column(
              children: [
                for (final entry in <(PowerMeshPolicyTier, String, String)>[
                  (
                    PowerMeshPolicyTier.eco,
                    s.t('topology.powerEcoTitle'),
                    s.t('topology.powerEcoSummary'),
                  ),
                  (
                    PowerMeshPolicyTier.smart,
                    s.t('topology.powerSmartTitle'),
                    s.t('topology.powerSmartSummary'),
                  ),
                  (
                    PowerMeshPolicyTier.alwaysOnDirect,
                    s.t('topology.powerAlwaysOnTitle'),
                    s.t('topology.powerAlwaysOnSummary'),
                  ),
                  (
                    PowerMeshPolicyTier.fullMeshNode,
                    s.t('topology.powerFullMeshTitle'),
                    s.t('topology.powerFullMeshSummary'),
                  ),
                ])
                  MiuixCheckboxPreference(
                    title: entry.$2,
                    summary: entry.$3,
                    value: powerTier == entry.$1,
                    onChanged: (selected) async {
                      if (!selected) return;
                      ref.read(powerPolicyProvider.notifier).state = entry.$1;
                      await api.setPowerPolicy(entry.$1);
                      await EchoPlatformServices.syncPowerForegroundService(entry.$1);
                      ref.invalidate(topologyGraphProvider);
                    },
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
