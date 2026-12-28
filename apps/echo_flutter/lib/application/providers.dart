import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../infrastructure/bridge/frb_bridge_api.dart';
import '../infrastructure/i18n/lang_pack_store.dart';
import '../infrastructure/platform/platform_services.dart';
import '../infrastructure/preferences/ui_prefs_store.dart';
import '../presentation/theme/echo_theme_tokens.dart';
import 'echo_api.dart';
import 'models.dart';

/// Overridden in `main()` after loading persisted preferences from disk so startup has zero flicker.
final initialUiPrefsProvider = Provider<UiPreferences>((ref) => const UiPreferences());

/// Overridden in `main()` with preloaded built-in + external `.echolang.json` packs.
final initialLangPacksProvider = Provider<List<LangPack>>(
  (ref) => const [LangPackStore.builtInZhCn, LangPackStore.builtInEnUs],
);

final uiPrefsStoreProvider = Provider<UiPrefsStore>((ref) => UiPrefsStore());

final langPackStoreProvider = Provider<LangPackStore>((ref) => LangPackStore());

/// Stateful notifier that updates UI & Liquid Glass preferences and persists them atomically.
class UiPrefsNotifier extends StateNotifier<UiPreferences> {
  UiPrefsNotifier(super.initial, this._store);

  final UiPrefsStore _store;

  Future<void> setUiScale(double scale) async {
    state = state.copyWith(uiScale: scale.clamp(0.75, 1.35));
    await _store.save(state);
  }

  Future<void> setFontScale(double scale) async {
    state = state.copyWith(fontScale: scale.clamp(0.75, 1.35));
    await _store.save(state);
  }

  Future<void> setAppearanceMode(AppAppearanceMode mode) async {
    state = state.copyWith(appearanceMode: mode, clearCustomTheme: true);
    await _store.save(state);
  }

  Future<void> setSeedColorHex(String hex) async {
    state = state.copyWith(seedColorHex: hex.toUpperCase(), clearCustomTheme: true);
    await _store.save(state);
  }

  Future<void> applyCustomThemeJson(String rawJson) async {
    EchoThemeTokens.fromThemeJson(rawJson);
    state = state.copyWith(customThemeJson: rawJson);
    await _store.save(state);
  }

  Future<void> resetCustomTheme() async {
    state = state.copyWith(clearCustomTheme: true);
    await _store.save(state);
  }

  Future<void> setFlagSecure(bool enabled) async {
    state = state.copyWith(flagSecureEnabled: enabled);
    await _store.save(state);
    await EchoPlatformServices.setScreenSecurityFlag(enabled);
  }

  Future<void> setLiquidGlassEnabled(bool enabled) async {
    state = state.copyWith(liquidGlassEnabled: enabled);
    await _store.save(state);
  }

  Future<void> setGlassPreset(LiquidGlassPreset preset) async {
    state = state.copyWith(glassPreset: preset);
    await _store.save(state);
  }

  Future<void> setGlassBlurRadius(double radius) async {
    state = state.copyWith(glassBlurRadius: radius.clamp(0.0, 48.0));
    await _store.save(state);
  }

  Future<void> setGlassAlpha(double alpha) async {
    state = state.copyWith(glassAlpha: alpha.clamp(0.35, 1.0));
    await _store.save(state);
  }

  Future<void> setGlassShowStroke(bool show) async {
    state = state.copyWith(glassShowStroke: show);
    await _store.save(state);
  }

  Future<void> setComponentCornerRadius(double radius) async {
    state = state.copyWith(componentCornerRadius: radius.clamp(8.0, 28.0));
    await _store.save(state);
  }

  Future<void> resetVisualEffects() async {
    state = state.copyWith(
      liquidGlassEnabled: true,
      glassPreset: LiquidGlassPreset.standard,
      glassBlurRadius: 22.0,
      glassAlpha: 0.84,
      glassShowStroke: true,
      componentCornerRadius: 16.0,
      chatWallpaper: ChatWallpaperKind.aurora,
    );
    await _store.save(state);
  }

  Future<void> setChatWallpaper(ChatWallpaperKind wallpaper) async {
    state = state.copyWith(chatWallpaper: wallpaper);
    await _store.save(state);
  }

  Future<void> setSidebarWidth(double width) async {
    state = state.copyWith(sidebarWidth: width.clamp(240.0, 420.0));
    await _store.save(state);
  }

  Future<void> setAutoLockMinutes(int minutes) async {
    state = state.copyWith(autoLockMinutes: minutes.clamp(0, 120));
    await _store.save(state);
  }

  Future<void> setDesktopNotificationsEnabled(bool enabled) async {
    state = state.copyWith(desktopNotificationsEnabled: enabled);
    await _store.save(state);
  }

  Future<void> addCustomFolder(String folder) async {
    final trimmed = folder.trim();
    if (trimmed.isEmpty || state.customFolders.contains(trimmed)) return;
    state = state.copyWith(customFolders: [...state.customFolders, trimmed]);
    await _store.save(state);
  }

  Future<void> removeCustomFolder(String folder) async {
    state = state.copyWith(
      customFolders: state.customFolders.where((f) => f != folder).toList(),
    );
    await _store.save(state);
  }

  Future<void> setLocaleCode(String? code) async {
    state = (code == null || code.isEmpty)
        ? state.copyWith(clearLocaleCode: true)
        : state.copyWith(localeCode: code);
    await _store.save(state);
  }

  Future<void> rememberLastAccountHint(String accountId) async {
    state = state.copyWith(lastAccountHint: accountId);
    await _store.save(state);
  }
}

/// Hot-reloading catalog of built-in and `~/.config/echo/langs/*.echolang.json` packs.
class LangCatalogNotifier extends StateNotifier<List<LangPack>> {
  LangCatalogNotifier(super.initial, this._store) {
    _watchSub = _store.watchChanges().listen((_) {
      unawaited(reload());
    });
  }

  final LangPackStore _store;
  StreamSubscription<void>? _watchSub;

  /// Rescans `~/.config/echo/langs/` and updates all subscribed widgets immediately.
  Future<List<LangPack>> reload() async {
    final loaded = await _store.loadAllPacks();
    if (mounted) {
      state = loaded;
    }
    return loaded;
  }

  /// Validates, saves, and hot-loads an external `.echolang.json` pack.
  Future<LangPack> importPack(String rawJson) async {
    final pack = await _store.saveExternalPack(rawJson);
    await reload();
    return pack;
  }

  /// Exports a starter translator template to `~/.config/echo/langs/custom-template.echolang.json`.
  Future<String> exportTemplate({String baseCode = 'en-US'}) async {
    final file = await _store.exportTemplateFile(baseCode: baseCode);
    await reload();
    return file.path;
  }

  @override
  void dispose() {
    unawaited(_watchSub?.cancel());
    super.dispose();
  }
}

final langCatalogProvider = StateNotifierProvider<LangCatalogNotifier, List<LangPack>>((ref) {
  final initial = ref.watch(initialLangPacksProvider);
  final store = ref.watch(langPackStoreProvider);
  return LangCatalogNotifier(initial, store);
});

/// System language tag synced from `PlatformDispatcher.locale`.
final systemLocaleTagProvider = StateProvider<String>((ref) => 'zh-CN');

/// Active localized string resolver (hot-updates instantaneously when language or pack changes).
final stringsProvider = Provider<EchoStrings>((ref) {
  final packs = ref.watch(langCatalogProvider);
  final preferredCode = ref.watch(uiPrefsProvider.select((p) => p.localeCode));
  final systemTag = ref.watch(systemLocaleTagProvider);
  return LangPackStore.resolve(
    packs: packs,
    preferredCode: preferredCode,
    systemLanguageTag: systemTag,
  );
});

final uiPrefsProvider = StateNotifierProvider<UiPrefsNotifier, UiPreferences>((ref) {
  final initial = ref.watch(initialUiPrefsProvider);
  final store = ref.watch(uiPrefsStoreProvider);
  return UiPrefsNotifier(initial, store);
});

/// Optional platform-specific data root (e.g. Android `context.filesDir/echo`).
final platformDataRootProvider = Provider<String?>((ref) => null);

/// Production-only Rust FFI bridge (`libecho_bridge`). Zero mock/demo backend.
final echoApiProvider = Provider<EchoApi>((ref) {
  final dataRoot = ref.watch(platformDataRootProvider);
  final bridge = RealEchoBridgeApi(dataRootPath: dataRoot);
  ref.onDispose(bridge.dispose);
  return bridge;
});

/// Currently unlocked account ID in this running process (unlocked only after real OPAQUE / mnemonic auth).
final activeAccountIdProvider = StateProvider<String?>((ref) => null);

final knownAccountsProvider = FutureProvider<List<AccountSummary>>((ref) async {
  return ref.watch(echoApiProvider).listKnownAccounts();
});

final accountsProvider = FutureProvider<List<AccountSummary>>((ref) async {
  return ref.watch(echoApiProvider).listAccounts();
});

final selectedFolderProvider = StateProvider<String>((ref) => 'all');

final selectedConversationIdProvider = StateProvider<String?>((ref) => null);

final topologyPolicyProvider = StateProvider<TopologyPolicyMode>((ref) => TopologyPolicyMode.auto);

final powerPolicyProvider = StateProvider<PowerMeshPolicyTier>((ref) => PowerMeshPolicyTier.smart);

final globalDefaultCryptoPolicyProvider = StateProvider<MultiSelectPolicyView>(
  (ref) => MultiSelectPolicyView.fromTemplate(CryptoTemplateKind.balanced),
);

/// Current platform brightness tracked from `WidgetsBinding` for `AppAppearanceMode.system`.
final platformBrightnessProvider = StateProvider<Brightness>((ref) => Brightness.dark);

/// Reactive [EchoThemeTokens] derived from persisted [UiPreferences].
final activeThemeTokensProvider = Provider<EchoThemeTokens>((ref) {
  final prefs = ref.watch(uiPrefsProvider);
  final sysBrightness = ref.watch(platformBrightnessProvider);
  final brightness = switch (prefs.appearanceMode) {
    AppAppearanceMode.dark => Brightness.dark,
    AppAppearanceMode.light => Brightness.light,
    AppAppearanceMode.system => sysBrightness,
  };
  final seedColor = EchoThemeTokens.parseStrictColor(prefs.seedColorHex);
  return EchoThemeTokens.fromSettings(
    brightness: brightness,
    seedColor: seedColor,
    customThemeJson: prefs.customThemeJson,
  );
});

final conversationsProvider = FutureProvider<List<ConversationSummary>>((ref) async {
  final api = ref.watch(echoApiProvider);
  final accountId = ref.watch(activeAccountIdProvider);
  if (accountId == null || accountId.isEmpty) return const [];
  return api.listConversations(accountId);
});

final messagesProvider =
    FutureProvider.family<List<MessageView>, ({String accountId, String conversationId})>(
  (ref, key) async {
    return ref.watch(echoApiProvider).listMessages(key.accountId, key.conversationId);
  },
);

final conversationMediaProvider =
    FutureProvider.family<List<MessageView>, ({String accountId, String conversationId})>(
  (ref, key) async {
    return ref.watch(echoApiProvider).listConversationMedia(key.accountId, key.conversationId);
  },
);

final peerFingerprintProvider =
    FutureProvider.family<PeerFingerprintView, ({String accountId, String conversationId})>(
  (ref, key) async {
    return ref.watch(echoApiProvider).getPeerFingerprint(key.accountId, key.conversationId);
  },
);

final nodeHealthProvider = FutureProvider<NodeHealthView?>((ref) async {
  final accountId = ref.watch(activeAccountIdProvider);
  if (accountId == null || accountId.isEmpty) return null;
  return ref.watch(echoApiProvider).pingNode(accountId);
});

final groupInfoProvider =
    FutureProvider.family<GroupInfoView, ({String accountId, String conversationId})>(
  (ref, key) async {
    return ref.watch(echoApiProvider).getGroupInfo(key.accountId, key.conversationId);
  },
);

final activeCallsProvider = FutureProvider<List<ActiveCallView>>((ref) async {
  final accountId = ref.watch(activeAccountIdProvider);
  if (accountId == null || accountId.isEmpty) return const [];
  return ref.watch(echoApiProvider).getActiveCalls(accountId);
});

final wasmModsProvider = FutureProvider<List<WasmModView>>((ref) async {
  final accountId = ref.watch(activeAccountIdProvider);
  if (accountId == null || accountId.isEmpty) return const [];
  return ref.watch(echoApiProvider).listWasmMods(accountId);
});

final securityAuditProvider = FutureProvider<List<SecurityAuditEntryView>>((ref) async {
  final accountId = ref.watch(activeAccountIdProvider);
  if (accountId == null || accountId.isEmpty) return const [];
  return ref.watch(echoApiProvider).listSecurityAudit(accountId);
});

final routeStatusProvider = StreamProvider<RouteStatusView>((ref) async* {
  final api = ref.watch(echoApiProvider);
  yield await api.getRouteStatus();
  yield* api.watchRouteStatus();
});

final topologyGraphProvider = FutureProvider<TopologyGraphView?>((ref) async {
  final accountId = ref.watch(activeAccountIdProvider);
  if (accountId == null || accountId.isEmpty) return null;
  ref.watch(topologyPolicyProvider);
  ref.watch(powerPolicyProvider);
  return ref.watch(echoApiProvider).getTopologyGraph(accountId);
});
