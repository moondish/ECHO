import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:echo_flutter/application/models.dart';
import 'package:echo_flutter/application/providers.dart';
import 'package:echo_flutter/infrastructure/i18n/lang_pack_store.dart';
import 'package:echo_flutter/infrastructure/preferences/ui_prefs_store.dart';
import 'package:echo_flutter/main.dart';
import 'package:echo_flutter/presentation/pages/settings_page.dart';
import 'package:echo_flutter/presentation/theme/echo_theme_tokens.dart';
import 'package:echo_flutter/presentation/widgets/call_overlay_bar.dart';
import 'package:echo_flutter/presentation/widgets/markdown_message_body.dart';
import 'package:echo_flutter/presentation/widgets/topology_graph_canvas.dart';
import 'package:echo_flutter/presentation/widgets/wasm_card_renderer.dart';

void main() {
  group('Theme Engine (.echotheme.json)', () {
    test('parses valid Midnight Ouroboros theme with linear-gradient and route tokens', () {
      const validJson = '''
      {
        "schemaVersion": 2,
        "id": "org.echo.midnight-ouroboros",
        "name": "Midnight Ouroboros",
        "appearance": "dark",
        "seedColor": "#4ea4f6",
        "tokens": {
          "surface.bgPrimary": "#0e1621",
          "surface.glassBlurPx": 16,
          "bubble.outgoingBg": "linear-gradient(135deg, #2b5278 0%, #244566 100%)",
          "border.subtle": "rgba(255, 255, 255, 0.08)",
          "route.directColor": "#38d9a9"
        }
      }
      ''';
      final tokens = EchoThemeTokens.fromThemeJson(validJson);
      expect(tokens.id, 'org.echo.midnight-ouroboros');
      expect(tokens.glassBlurPx, 16);
      expect(tokens.bubbleOutgoingGradient, isNotNull);
      expect(tokens.bubbleOutgoingGradient!.colors.length, 2);
    });

    test('rejects external url(), excessive blur radius, and >4 gradient stops', () {
      const evilUrl = '''
      {
        "schemaVersion": 2,
        "id": "evil",
        "name": "Evil",
        "tokens": { "surface.bgPrimary": "url(https://attacker.example/bg.png)" }
      }
      ''';
      expect(() => EchoThemeTokens.fromThemeJson(evilUrl), throwsFormatException);

      const blurOverflow = '''
      {
        "schemaVersion": 2,
        "id": "blur",
        "name": "Blur Bomb",
        "tokens": { "surface.glassBlurPx": 999 }
      }
      ''';
      expect(() => EchoThemeTokens.fromThemeJson(blurOverflow), throwsFormatException);

      const fiveStops = '''
      {
        "schemaVersion": 2,
        "id": "grad",
        "name": "5 Stops",
        "tokens": {
          "bubble.outgoingBg": "linear-gradient(90deg, #111111 0%, #222222 25%, #333333 50%, #444444 75%, #555555 100%)"
        }
      }
      ''';
      expect(() => EchoThemeTokens.fromThemeJson(fiveStops), throwsFormatException);
    });
  });

  group('WASM Mod Declarative Card Whitelist', () {
    test('accepts valid whitelisted poll card', () {
      final valid = jsonEncode({
        'type': 'column',
        'children': [
          {'type': 'text', 'value': 'Poll', 'style': 'title'},
          {'type': 'progress', 'value': 0.5},
          {'type': 'button', 'label': 'Vote A', 'action_id': 'vote:0'},
          {'type': 'divider'},
        ],
      });
      final parsed = parseAndValidateWasmCardJson(valid);
      expect(parsed['type'], 'column');
    });

    test('rejects unknown widget types, URLs in buttons/images, depth > 12, and nodes > 256', () {
      final htmlInject = jsonEncode({'type': 'webview', 'html': '<script>alert(1)</script>'});
      expect(() => parseAndValidateWasmCardJson(htmlInject), throwsFormatException);

      final urlButton = jsonEncode({
        'type': 'button',
        'label': 'Click',
        'action_id': 'https://evil.example/phish',
      });
      expect(() => parseAndValidateWasmCardJson(urlButton), throwsFormatException);

      final remoteImage = jsonEncode({
        'type': 'image',
        'chunk_ref': 'https://evil.example/tracker.png',
      });
      expect(() => parseAndValidateWasmCardJson(remoteImage), throwsFormatException);

      Map<String, dynamic> deep = {'type': 'text', 'value': 'leaf'};
      for (var i = 0; i < 13; i++) {
        deep = {'type': 'column', 'children': [deep]};
      }
      expect(() => parseAndValidateWasmCardJson(jsonEncode(deep)), throwsFormatException);

      final many = {
        'type': 'column',
        'children': List.generate(260, (i) => {'type': 'text', 'value': 'n$i'}),
      };
      expect(() => parseAndValidateWasmCardJson(jsonEncode(many)), throwsFormatException);
    });
  });

  group('Four-Dimensional Multi-Select Crypto Policy', () {
    test('computes tiers and detects downgrades accurately', () {
      final het = MultiSelectPolicyView.fromTemplate(CryptoTemplateKind.heterogeneous);
      const classical = MultiSelectPolicyView(
        kemAlgs: [EchoAlgCatalog.kemX25519],
        sigAlgs: [EchoAlgCatalog.sigEd25519],
        aeadAlgs: [EchoAlgCatalog.aeadChaCha20],
        kdfAlgs: [EchoAlgCatalog.kdfHkdfBlake3],
      );
      expect(het.securityTier, SecurityTierView.multiHeterogeneousPqc);
      expect(classical.securityTier, SecurityTierView.classicalOnly);
      expect(het.isDowngradeTo(classical), isTrue);
      expect(classical.isDowngradeTo(het), isFalse);
    });
  });

  group('UI Preferences & Liquid Glass Persistence', () {
    test('persists font scale, theme color, Liquid Glass effects, and corner radius to disk', () async {
      final tmpDir = await Directory.systemTemp.createTemp('echo_prefs_test_');
      addTearDown(() => tmpDir.delete(recursive: true));

      final store = UiPrefsStore(customFile: File('${tmpDir.path}/ui_prefs.json'));
      const saved = UiPreferences(
        uiScale: 1.15,
        fontScale: 1.05,
        appearanceMode: AppAppearanceMode.light,
        seedColorHex: '#12B886',
        flagSecureEnabled: true,
        liquidGlassEnabled: true,
        glassPreset: LiquidGlassPreset.vivid,
        glassBlurRadius: 34.0,
        glassAlpha: 0.72,
        glassShowStroke: false,
        componentCornerRadius: 22.0,
        chatWallpaper: ChatWallpaperKind.mesh,
        sidebarWidth: 368.0,
        autoLockMinutes: 15,
        desktopNotificationsEnabled: false,
        customFolders: ['Work', 'Lab'],
        localeCode: 'en-US',
        lastAccountHint: 'neo@echo.example.org',
      );
      await store.save(saved);

      final reloaded = await store.load();
      expect(reloaded.uiScale, closeTo(1.15, 0.001));
      expect(reloaded.fontScale, closeTo(1.05, 0.001));
      expect(reloaded.appearanceMode, AppAppearanceMode.light);
      expect(reloaded.seedColorHex, '#12B886');
      expect(reloaded.flagSecureEnabled, isTrue);
      expect(reloaded.liquidGlassEnabled, isTrue);
      expect(reloaded.glassPreset, LiquidGlassPreset.vivid);
      expect(reloaded.glassBlurRadius, closeTo(34.0, 0.01));
      expect(reloaded.glassAlpha, closeTo(0.72, 0.01));
      expect(reloaded.glassShowStroke, isFalse);
      expect(reloaded.componentCornerRadius, closeTo(22.0, 0.01));
      expect(reloaded.chatWallpaper, ChatWallpaperKind.mesh);
      expect(reloaded.sidebarWidth, closeTo(368.0, 0.01));
      expect(reloaded.autoLockMinutes, 15);
      expect(reloaded.desktopNotificationsEnabled, isFalse);
      expect(reloaded.customFolders, ['Work', 'Lab']);
      expect(reloaded.localeCode, 'en-US');
      expect(reloaded.lastAccountHint, 'neo@echo.example.org');
    });
  });

  group('Hot-Loaded Language Packs (.echolang.json)', () {
    test('built-in zh-CN and en-US dictionaries maintain 100% key parity', () {
      final zhKeys = LangPackStore.builtInZhCn.strings.keys.toSet();
      final enKeys = LangPackStore.builtInEnUs.strings.keys.toSet();
      expect(zhKeys.difference(enKeys), isEmpty);
      expect(enKeys.difference(zhKeys), isEmpty);
    });

    test('resolves placeholders, fallback chain, external pack hot-load, and partial override', () async {
      final tmpDir = await Directory.systemTemp.createTemp('echo_langs_test_');
      addTearDown(() => tmpDir.delete(recursive: true));

      final store = LangPackStore(customDir: tmpDir);

      // Save a brand-new Japanese external pack with partial strings (relies on en-US fallback).
      const jaJson = '''
      {
        "schemaVersion": 1,
        "code": "ja-JP",
        "name": "日本語",
        "fallback": "en-US",
        "strings": {
          "common.settings": "設定",
          "settings.fontScaleLabel": "フォント倍率: {percent}%"
        }
      }
      ''';
      final savedJa = await store.saveExternalPack(jaJson);
      expect(savedJa.code, 'ja-JP');

      // Also save a partial override of built-in en-US.
      const enOverride = '''
      {
        "schemaVersion": 1,
        "code": "en-US",
        "name": "English (Custom)",
        "fallback": "zh-CN",
        "strings": {
          "common.send": "Transmit"
        }
      }
      ''';
      await store.saveExternalPack(enOverride);

      final packs = await store.loadAllPacks();
      final jaStrings = LangPackStore.resolve(
        packs: packs,
        preferredCode: 'ja-JP',
        systemLanguageTag: 'zh-CN',
      );
      expect(jaStrings.t('common.settings'), '設定');
      expect(jaStrings.t('settings.fontScaleLabel', {'percent': 110}), 'フォント倍率: 110%');
      // Missing key in ja-JP falls back to en-US (including external partial override).
      expect(jaStrings.t('common.send'), 'Transmit');
      expect(jaStrings.t('common.cancel'), 'Cancel');

      // Exported template is valid JSON and readable.
      final templateFile = await store.exportTemplateFile(baseCode: 'en-US');
      expect(await templateFile.exists(), isTrue);
      final parsedTpl = LangPack.fromJsonString(await templateFile.readAsString());
      expect(parsedTpl.code, 'custom');
    });

    test('rejects invalid schemaVersion and illegal language codes', () {
      expect(
        () => LangPack.fromJsonString(
          '{"schemaVersion": 99, "code": "fr-FR", "name": "Fr", "strings": {}}',
        ),
        throwsFormatException,
      );
      expect(
        () => LangPack.fromJsonString(
          '{"schemaVersion": 1, "code": "../evil", "name": "Bad", "strings": {}}',
        ),
        throwsFormatException,
      );
    });
  });

  group('UI Responsiveness & Non-Blocking Liquid Glass', () {
    testWidgets('AuthPage pumps, settles cleanly without repaint deadlock, and switches tabs', (
      tester,
    ) async {
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            initialUiPrefsProvider.overrideWithValue(
              const UiPreferences(localeCode: 'zh-CN', liquidGlassEnabled: true),
            ),
            knownAccountsProvider.overrideWith((ref) async => const <AccountSummary>[]),
          ],
          child: const EchoApp(),
        ),
      );
      await tester.pumpAndSettle();

      // Verify initial Chinese login screen rendered and settled.
      expect(find.text('登录并解锁加密金库'), findsOneWidget);

      // Tap Register tab and verify immediate UI response.
      await tester.tap(find.text('注册'));
      await tester.pumpAndSettle();
      expect(find.text('注册账号并生成 24 词助记词'), findsOneWidget);
    });

    testWidgets('SettingsPage renders transparent category sidebar and switches categories', (
      tester,
    ) async {
      await tester.binding.setSurfaceSize(const Size(1024, 720));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      final tokens = EchoThemeTokens.midnightOuroboros();
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            initialUiPrefsProvider.overrideWithValue(
              const UiPreferences(localeCode: 'zh-CN', liquidGlassEnabled: true),
            ),
          ],
          child: MiuixTheme(
            data: MiuixThemeData.dark(colors: tokens.toMiuixColors()),
            child: const MaterialApp(
              home: Material(
                type: MaterialType.transparency,
                child: SettingsPage(),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('多语言'), findsOneWidget);
      expect(find.text('组件效果'), findsOneWidget);
      expect(find.text('字体显示'), findsOneWidget);
      expect(find.text('多语言与热加载语言包 (.echolang.json)'), findsOneWidget);

      await tester.tap(find.text('字体显示'));
      await tester.pumpAndSettle();
      expect(find.text('字体与显示（自动持久化保存）'), findsOneWidget);

      // Verify both Global UI Scale & Font Scale MiuixSliders have non-zero interactive width
      final sliders = tester.widgetList<MiuixSlider>(find.byType(MiuixSlider)).toList();
      expect(sliders.length, 2);
      final sliderSize = tester.getSize(find.byType(MiuixSlider).first);
      expect(sliderSize.width, greaterThan(100));
      await tester.tap(find.text('110%'));
      await tester.pumpAndSettle();
      expect(find.text('全局界面缩放：110%'), findsOneWidget);
      await tester.tap(find.text('115%'));
      await tester.pumpAndSettle();
      expect(find.text('全局字体缩放：115%'), findsOneWidget);
    });

    testWidgets('MiuixTextField hides placeholder label immediately when text is entered', (
      tester,
    ) async {
      final ctrl = TextEditingController();
      addTearDown(ctrl.dispose);
      final tokens = EchoThemeTokens.midnightOuroboros();
      await tester.pumpWidget(
        MiuixTheme(
          data: MiuixThemeData.dark(colors: tokens.toMiuixColors()),
          child: MaterialApp(
            home: Scaffold(
              body: Padding(
                padding: const EdgeInsets.all(16),
                child: MiuixTextField(
                  controller: ctrl,
                  label: '输入加密消息',
                  useLabelAsPlaceholder: true,
                ),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.text('输入加密消息'), findsOneWidget);

      await tester.enterText(find.byType(TextField), '你好 ECHO');
      await tester.pumpAndSettle();
      expect(find.text('输入加密消息'), findsNothing);
      expect(find.text('你好 ECHO'), findsOneWidget);
    });

    test('all i18n keys referenced across lib/ exist in builtInZhCn and builtInEnUs', () {
      final zhKeys = LangPackStore.builtInZhCn.strings.keys.toSet();
      final enKeys = LangPackStore.builtInEnUs.strings.keys.toSet();
      final pattern = RegExp(r"(?:\bs|strings|widget\.strings|updatedStrings)\.t\(\s*'([^']+)'");
      final missing = <String>[];
      for (final entity in Directory('lib').listSync(recursive: true)) {
        if (entity is File && entity.path.endsWith('.dart')) {
          final content = entity.readAsStringSync();
          for (final match in pattern.allMatches(content)) {
            final key = match.group(1)!;
            if (!zhKeys.contains(key) || !enKeys.contains(key)) {
              missing.add('$key (${entity.path})');
            }
          }
        }
      }
      expect(missing, isEmpty);
    });

    testWidgets('MarkdownMessageBody renders fenced code blocks and inline formatting offline', (
      tester,
    ) async {
      var copied = false;
      final tokens = EchoThemeTokens.midnightOuroboros();
      await tester.pumpWidget(
        MiuixTheme(
          data: MiuixThemeData.dark(colors: tokens.toMiuixColors()),
          child: MaterialApp(
            home: Scaffold(
              body: MarkdownMessageBody(
                text: 'Check **bold** and `inline`:\n```rust\nfn main() {}\n```',
                isOutgoing: false,
                tokens: tokens,
                copyCodeLabel: '复制代码',
                onCopied: () => copied = true,
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();

      expect(find.text('rust'), findsOneWidget);
      expect(find.text('fn main() {}'), findsOneWidget);
      expect(find.text('复制代码'), findsOneWidget);

      await tester.tap(find.text('复制代码'));
      await tester.pump();
      expect(copied, isTrue);
    });

    testWidgets('CallOverlayBar renders plain-text 4-word SFrame SAS and controls', (
      tester,
    ) async {
      var hungUp = false;
      final tokens = EchoThemeTokens.midnightOuroboros();
      final strings = LangPackStore.resolve(
        packs: const [LangPackStore.builtInZhCn, LangPackStore.builtInEnUs],
        preferredCode: 'zh-CN',
        systemLanguageTag: 'zh-CN',
      );
      await tester.pumpWidget(
        MiuixTheme(
          data: MiuixThemeData.dark(colors: tokens.toMiuixColors()),
          child: MaterialApp(
            home: Scaffold(
              body: CallOverlayBar(
                call: ActiveCallView(
                  callId: 'call-1',
                  conversationId: 'dm-1',
                  peerId: 'bob@127.0.0.1:7443',
                  videoEnabled: true,
                  state: 'active',
                  sasWords: const ['ORBIT', 'PULSE', 'PRISM', 'AEGIS'],
                  audioCodec: 'opus',
                  videoCodec: 'av1',
                  startedAtMs: DateTime.now().millisecondsSinceEpoch,
                  sframeFramesVerified: 3,
                ),
                prefs: const UiPreferences(),
                tokens: tokens,
                strings: strings,
                onAnswer: () {},
                onHangup: () => hungUp = true,
              ),
            ),
          ),
        ),
      );
      await tester.pump();

      expect(find.textContaining('ORBIT · PULSE · PRISM · AEGIS'), findsOneWidget);
      await tester.tap(find.text('挂断'));
      await tester.pump();
      expect(hungUp, isTrue);
    });

    testWidgets('TopologyGraphCanvas renders live contact and multi-hop group graph cleanly', (
      tester,
    ) async {
      final tokens = EchoThemeTokens.midnightOuroboros();
      final strings = LangPackStore.resolve(
        packs: const [LangPackStore.builtInZhCn, LangPackStore.builtInEnUs],
        preferredCode: 'zh-CN',
        systemLanguageTag: 'zh-CN',
      );
      const graph = TopologyGraphView(
        accountId: 'Alice@127.0.0.1:7443',
        homeNodeHost: '127.0.0.1:7443',
        topologyMode: 'tree',
        powerPolicy: 'smart',
        maxHops: 4,
        forwardedBytes: 2048,
        nodes: [
          TopologyNodeView(
            id: 'me',
            label: 'Alice@127.0.0.1:7443',
            subtitle: 'Linux Desktop',
            kind: 'self',
            online: true,
            rttMs: 0,
          ),
          TopologyNodeView(
            id: 'server:127.0.0.1:7443',
            label: '127.0.0.1:7443',
            subtitle: '归属节点 · 3 ms',
            kind: 'home_node',
            online: true,
            rttMs: 3,
          ),
          TopologyNodeView(
            id: 'group:grp-1',
            label: 'Relay Group',
            subtitle: 'Epoch 2 · 3 人 · 多跳转发开',
            kind: 'group',
            online: true,
          ),
          TopologyNodeView(
            id: 'peer:Bob@127.0.0.1:7443',
            label: 'Bob',
            subtitle: 'Bob@127.0.0.1:7443',
            kind: 'peer',
            online: true,
          ),
          TopologyNodeView(
            id: 'peer:Carol@127.0.0.1:7443',
            label: 'Carol',
            subtitle: 'Carol@127.0.0.1:7443',
            kind: 'peer',
            online: true,
          ),
        ],
        edges: [
          TopologyEdgeView(
            from: 'me',
            to: 'server:127.0.0.1:7443',
            kind: 'home_relay',
            label: '3 ms',
            hopIndex: 1,
          ),
          TopologyEdgeView(
            from: 'me',
            to: 'group:grp-1',
            kind: 'group_member',
            label: 'PQ-MLS E2',
            hopIndex: 1,
          ),
          TopologyEdgeView(
            from: 'me',
            to: 'peer:Bob@127.0.0.1:7443',
            kind: 'group_hop',
            label: '第 1 跳转发',
            hopIndex: 1,
          ),
          TopologyEdgeView(
            from: 'peer:Bob@127.0.0.1:7443',
            to: 'peer:Carol@127.0.0.1:7443',
            kind: 'group_hop',
            label: '第 2 跳转发',
            hopIndex: 2,
          ),
        ],
      );

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: TopologyGraphCanvas(graph: graph, tokens: tokens, strings: strings),
            ),
          ),
        ),
      );
      await tester.pump();
      expect(find.textContaining('5 个节点 · 4 条链路'), findsOneWidget);
      expect(find.text('TTL <= 4'), findsOneWidget);
    });
  });
}
