import 'dart:io' show Directory, File, Platform;

import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'application/providers.dart';
import 'infrastructure/i18n/lang_pack_store.dart';
import 'infrastructure/platform/platform_services.dart';
import 'infrastructure/preferences/ui_prefs_store.dart';
import 'presentation/pages/auth_page.dart';
import 'presentation/pages/home_shell.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  String? platformDataRoot;
  UiPrefsStore prefsStore;
  LangPackStore langStore;
  if (Platform.isAndroid) {
    final filesDir = await EchoPlatformServices.getAppFilesDir();
    if (filesDir != null && filesDir.isNotEmpty) {
      platformDataRoot = '$filesDir/echo';
      prefsStore = UiPrefsStore(customFile: File('$filesDir/echo/ui_prefs.json'));
      langStore = LangPackStore(customDir: Directory('$filesDir/echo/langs'));
    } else {
      prefsStore = UiPrefsStore();
      langStore = LangPackStore();
    }
  } else {
    prefsStore = UiPrefsStore();
    langStore = LangPackStore();
  }
  final loadedPrefs = await prefsStore.load();
  final loadedLangPacks = await langStore.loadAllPacks();
  if (loadedPrefs.flagSecureEnabled) {
    await EchoPlatformServices.setScreenSecurityFlag(true);
  }
  runApp(
    ProviderScope(
      overrides: [
        uiPrefsStoreProvider.overrideWithValue(prefsStore),
        initialUiPrefsProvider.overrideWithValue(loadedPrefs),
        langPackStoreProvider.overrideWithValue(langStore),
        initialLangPacksProvider.overrideWithValue(loadedLangPacks),
        if (platformDataRoot != null)
          platformDataRootProvider.overrideWithValue(platformDataRoot),
      ],
      child: const EchoApp(),
    ),
  );
}

/// Production ECHO v2.1 Flutter application wrapping [MiuixTheme], [MaterialApp],
/// persisted font scaling, Liquid Glass settings, and a root [Material] + [DefaultTextStyle]
/// preventing Flutter's debug double-underline fallback style.
class EchoApp extends ConsumerStatefulWidget {
  const EchoApp({super.key});

  @override
  ConsumerState<EchoApp> createState() => _EchoAppState();
}

class _EchoAppState extends ConsumerState<EchoApp> with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      _syncPlatformBrightness();
      _syncSystemLocale();
    });
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangePlatformBrightness() {
    _syncPlatformBrightness();
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    _syncSystemLocale();
  }

  void _syncPlatformBrightness() {
    if (!mounted) return;
    final b = WidgetsBinding.instance.platformDispatcher.platformBrightness;
    ref.read(platformBrightnessProvider.notifier).state = b;
  }

  void _syncSystemLocale() {
    if (!mounted) return;
    final tag = WidgetsBinding.instance.platformDispatcher.locale.toLanguageTag();
    ref.read(systemLocaleTagProvider.notifier).state = tag;
  }

  @override
  Widget build(BuildContext context) {
    final prefs = ref.watch(uiPrefsProvider);
    final tokens = ref.watch(activeThemeTokensProvider);
    final strings = ref.watch(stringsProvider);
    final activeAccountId = ref.watch(activeAccountIdProvider);
    final miuixColors = tokens.toMiuixColors();
    final miuixThemeData = tokens.appearance == Brightness.dark
        ? MiuixThemeData.dark(colors: miuixColors)
        : MiuixThemeData.light(colors: miuixColors);

    final isSignedIn = activeAccountId != null && activeAccountId.isNotEmpty;

    return MiuixTheme(
      data: miuixThemeData,
      child: MaterialApp(
        title: strings.t('app.title'),
        debugShowCheckedModeBanner: false,
        theme: ThemeData(
          useMaterial3: true,
          brightness: tokens.appearance,
          colorScheme: ColorScheme.fromSeed(
            seedColor: tokens.accentPrimary,
            brightness: tokens.appearance,
          ),
          scaffoldBackgroundColor: tokens.surfaceBgPrimary,
          extensions: <ThemeExtension<dynamic>>[tokens],
        ),
        builder: (context, child) {
          final mq = MediaQuery.of(context);
          final uiScale = prefs.uiScale.clamp(0.75, 1.35);
          final scaledMq = (uiScale - 1.0).abs() < 0.001
              ? mq.copyWith(textScaler: TextScaler.linear(prefs.fontScale))
              : mq.copyWith(
                  size: mq.size / uiScale,
                  padding: mq.padding / uiScale,
                  viewPadding: mq.viewPadding / uiScale,
                  viewInsets: mq.viewInsets / uiScale,
                  devicePixelRatio: mq.devicePixelRatio * uiScale,
                  textScaler: TextScaler.linear(prefs.fontScale),
                );
          final inner = MediaQuery(
            data: scaledMq,
            child: Material(
              type: MaterialType.transparency,
              child: DefaultTextStyle(
                style: TextStyle(
                  fontSize: 14,
                  height: 1.4,
                  color: tokens.textPrimary,
                  decoration: TextDecoration.none,
                ),
                child: child ?? const SizedBox.shrink(),
              ),
            ),
          );
          if ((uiScale - 1.0).abs() < 0.001 || mq.size.isEmpty) {
            return inner;
          }
          return FittedBox(
            fit: BoxFit.fill,
            alignment: Alignment.topLeft,
            child: SizedBox(
              width: mq.size.width / uiScale,
              height: mq.size.height / uiScale,
              child: inner,
            ),
          );
        },
        home: isSignedIn ? const HomeShell() : const AuthPage(),
      ),
    );
  }
}
