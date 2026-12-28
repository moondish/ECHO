import 'dart:convert';
import 'dart:io' show Directory, File, Platform;

import 'package:flutter/foundation.dart';

/// Allowed appearance modes persisted in UI preferences.
enum AppAppearanceMode {
  dark,
  light,
  system,
}

/// HyperOS 4 Liquid Glass visual presets controllable from Settings.
enum LiquidGlassPreset {
  thin,
  standard,
  frosted,
  vivid,
}

/// Pure local procedural chat wallpapers (zero external assets/URLs).
enum ChatWallpaperKind {
  none,
  aurora,
  grid,
  mesh,
}

/// Persisted non-secret UI preferences (`PLAN_v2.1.md` §11.2 allows UI preferences only;
/// keys, tokens, mnemonics, and message plaintext are strictly forbidden here).
@immutable
class UiPreferences {
  const UiPreferences({
    this.uiScale = 1.0,
    this.fontScale = 0.88,
    this.appearanceMode = AppAppearanceMode.dark,
    this.seedColorHex = '#4EA4F6',
    this.customThemeJson,
    this.flagSecureEnabled = false,
    this.liquidGlassEnabled = true,
    this.glassPreset = LiquidGlassPreset.standard,
    this.glassBlurRadius = 22.0,
    this.glassAlpha = 0.84,
    this.glassShowStroke = true,
    this.componentCornerRadius = 16.0,
    this.chatWallpaper = ChatWallpaperKind.aurora,
    this.sidebarWidth = 310.0,
    this.autoLockMinutes = 0,
    this.desktopNotificationsEnabled = true,
    this.customFolders = const <String>[],
    this.localeCode,
    this.lastAccountHint,
  });

  factory UiPreferences.fromJson(Map<String, dynamic> json) {
    final uiScale = ((json['uiScale'] as num?)?.toDouble() ?? 1.0).clamp(0.75, 1.35);
    final scale = ((json['fontScale'] as num?)?.toDouble() ?? 0.88).clamp(0.75, 1.35);

    final modeStr = json['appearanceMode'] as String? ?? 'dark';
    final mode = switch (modeStr) {
      'light' => AppAppearanceMode.light,
      'system' => AppAppearanceMode.system,
      _ => AppAppearanceMode.dark,
    };

    final presetStr = json['glassPreset'] as String? ?? 'standard';
    final preset = switch (presetStr) {
      'thin' => LiquidGlassPreset.thin,
      'frosted' => LiquidGlassPreset.frosted,
      'vivid' => LiquidGlassPreset.vivid,
      _ => LiquidGlassPreset.standard,
    };

    final wallpaperStr = json['chatWallpaper'] as String? ?? 'aurora';
    final wallpaper = switch (wallpaperStr) {
      'none' => ChatWallpaperKind.none,
      'grid' => ChatWallpaperKind.grid,
      'mesh' => ChatWallpaperKind.mesh,
      _ => ChatWallpaperKind.aurora,
    };

    final seedRaw = json['seedColorHex'] as String? ?? '#4EA4F6';
    final seed = RegExp(r'^#[0-9a-fA-F]{6}$').hasMatch(seedRaw) ? seedRaw : '#4EA4F6';

    final blurRadius = ((json['glassBlurRadius'] as num?)?.toDouble() ?? 22.0).clamp(0.0, 48.0);
    final glassAlpha = ((json['glassAlpha'] as num?)?.toDouble() ?? 0.84).clamp(0.35, 1.0);
    final cornerRadius =
        ((json['componentCornerRadius'] as num?)?.toDouble() ?? 16.0).clamp(8.0, 28.0);
    final sidebarWidth = ((json['sidebarWidth'] as num?)?.toDouble() ?? 310.0).clamp(240.0, 420.0);
    final autoLockMinutes = ((json['autoLockMinutes'] as num?)?.toInt() ?? 0).clamp(0, 120);
    final customFolders = (json['customFolders'] as List<dynamic>? ?? const <dynamic>[])
        .whereType<String>()
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toSet()
        .toList();

    return UiPreferences(
      uiScale: uiScale,
      fontScale: scale,
      appearanceMode: mode,
      seedColorHex: seed,
      customThemeJson: json['customThemeJson'] as String?,
      flagSecureEnabled: json['flagSecureEnabled'] as bool? ?? false,
      liquidGlassEnabled: json['liquidGlassEnabled'] as bool? ?? true,
      glassPreset: preset,
      glassBlurRadius: blurRadius,
      glassAlpha: glassAlpha,
      glassShowStroke: json['glassShowStroke'] as bool? ?? true,
      componentCornerRadius: cornerRadius,
      chatWallpaper: wallpaper,
      sidebarWidth: sidebarWidth,
      autoLockMinutes: autoLockMinutes,
      desktopNotificationsEnabled: json['desktopNotificationsEnabled'] as bool? ?? true,
      customFolders: customFolders,
      localeCode: json['localeCode'] as String?,
      lastAccountHint: json['lastAccountHint'] as String?,
    );
  }

  /// Whole-UI proportional scale factor (`0.75..=1.35`, scales icons, layout, spacing & text uniformly).
  final double uiScale;

  /// Text scale factor (`0.75..=1.35`).
  final double fontScale;

  /// Dark / Light / System appearance preference.
  final AppAppearanceMode appearanceMode;

  /// Monet / accent seed color hex (`#RRGGBB`).
  final String seedColorHex;

  /// Optional validated `.echotheme.json` theme override.
  final String? customThemeJson;

  /// Screen-capture protection toggle (`FLAG_SECURE`).
  final bool flagSecureEnabled;

  /// Master toggle for HyperOS 4 Liquid Glass surfaces.
  final bool liquidGlassEnabled;

  /// Liquid Glass preset (`thin` / `standard` / `frosted` / `vivid`).
  final LiquidGlassPreset glassPreset;

  /// Gaussian blur radius in logical pixels (`0..=48`).
  final double glassBlurRadius;

  /// Surface tint/glass opacity (`0.35..=1.0`).
  final double glassAlpha;

  /// Whether to render specular glass rim stroke.
  final bool glassShowStroke;

  /// Unified squircle/card component corner radius (`8..=28`).
  final double componentCornerRadius;

  /// Pure local procedural chat canvas wallpaper.
  final ChatWallpaperKind chatWallpaper;

  /// Desktop conversation sidebar width (`240..=420`).
  final double sidebarWidth;

  /// Idle auto-lock timeout in minutes (`0` = disabled).
  final int autoLockMinutes;

  /// Desktop OS notification toggle when window is unfocused.
  final bool desktopNotificationsEnabled;

  /// User-defined conversation folder filter names.
  final List<String> customFolders;

  /// Selected `.echolang.json` language code (`null` = follow system locale).
  final String? localeCode;

  /// Last typed federated account ID hint for pre-filling the login input (never auto-logs in without password).
  final String? lastAccountHint;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'uiScale': uiScale,
        'fontScale': fontScale,
        'appearanceMode': appearanceMode.name,
        'seedColorHex': seedColorHex,
        'customThemeJson': customThemeJson,
        'flagSecureEnabled': flagSecureEnabled,
        'liquidGlassEnabled': liquidGlassEnabled,
        'glassPreset': glassPreset.name,
        'glassBlurRadius': glassBlurRadius,
        'glassAlpha': glassAlpha,
        'glassShowStroke': glassShowStroke,
        'componentCornerRadius': componentCornerRadius,
        'chatWallpaper': chatWallpaper.name,
        'sidebarWidth': sidebarWidth,
        'autoLockMinutes': autoLockMinutes,
        'desktopNotificationsEnabled': desktopNotificationsEnabled,
        'customFolders': customFolders,
        'localeCode': localeCode,
        'lastAccountHint': lastAccountHint,
      };

  UiPreferences copyWith({
    double? uiScale,
    double? fontScale,
    AppAppearanceMode? appearanceMode,
    String? seedColorHex,
    String? customThemeJson,
    bool clearCustomTheme = false,
    bool? flagSecureEnabled,
    bool? liquidGlassEnabled,
    LiquidGlassPreset? glassPreset,
    double? glassBlurRadius,
    double? glassAlpha,
    bool? glassShowStroke,
    double? componentCornerRadius,
    ChatWallpaperKind? chatWallpaper,
    double? sidebarWidth,
    int? autoLockMinutes,
    bool? desktopNotificationsEnabled,
    List<String>? customFolders,
    String? localeCode,
    bool clearLocaleCode = false,
    String? lastAccountHint,
  }) {
    return UiPreferences(
      uiScale: uiScale ?? this.uiScale,
      fontScale: fontScale ?? this.fontScale,
      appearanceMode: appearanceMode ?? this.appearanceMode,
      seedColorHex: seedColorHex ?? this.seedColorHex,
      customThemeJson: clearCustomTheme ? null : (customThemeJson ?? this.customThemeJson),
      flagSecureEnabled: flagSecureEnabled ?? this.flagSecureEnabled,
      liquidGlassEnabled: liquidGlassEnabled ?? this.liquidGlassEnabled,
      glassPreset: glassPreset ?? this.glassPreset,
      glassBlurRadius: glassBlurRadius ?? this.glassBlurRadius,
      glassAlpha: glassAlpha ?? this.glassAlpha,
      glassShowStroke: glassShowStroke ?? this.glassShowStroke,
      componentCornerRadius: componentCornerRadius ?? this.componentCornerRadius,
      chatWallpaper: chatWallpaper ?? this.chatWallpaper,
      sidebarWidth: sidebarWidth ?? this.sidebarWidth,
      autoLockMinutes: autoLockMinutes ?? this.autoLockMinutes,
      desktopNotificationsEnabled:
          desktopNotificationsEnabled ?? this.desktopNotificationsEnabled,
      customFolders: customFolders ?? this.customFolders,
      localeCode: clearLocaleCode ? null : (localeCode ?? this.localeCode),
      lastAccountHint: lastAccountHint ?? this.lastAccountHint,
    );
  }
}

/// Local JSON file store for non-secret [UiPreferences] (`~/.config/echo/ui_prefs.json`).
class UiPrefsStore {
  UiPrefsStore({File? customFile}) : _fileOverride = customFile;

  final File? _fileOverride;
  Future<void> _writeChain = Future<void>.value();
  int _writeSeq = 0;

  File _resolveFile() {
    if (_fileOverride != null) return _fileOverride;
    final env = Platform.environment;
    String baseDir;
    if (Platform.isWindows) {
      baseDir = env['APPDATA'] ?? Directory.systemTemp.path;
    } else {
      final xdg = env['XDG_CONFIG_HOME'];
      if (xdg != null && xdg.isNotEmpty) {
        baseDir = xdg;
      } else {
        final home = env['HOME'];
        baseDir = (home != null && home.isNotEmpty) ? '$home/.config' : Directory.systemTemp.path;
      }
    }
    return File('$baseDir/echo/ui_prefs.json');
  }

  /// Loads persisted UI preferences, falling back cleanly to defaults if missing/corrupt.
  Future<UiPreferences> load() async {
    try {
      final file = _resolveFile();
      if (!await file.exists()) {
        return const UiPreferences();
      }
      final raw = await file.readAsString();
      final decoded = jsonDecode(raw);
      if (decoded is Map<String, dynamic>) {
        return UiPreferences.fromJson(decoded);
      }
    } on Object {
      return const UiPreferences();
    }
    return const UiPreferences();
  }

  /// Persists [prefs] atomically to disk with serialized unique temp files (eliminates slider write races).
  Future<void> save(UiPreferences prefs) {
    final seq = ++_writeSeq;
    _writeChain = _writeChain.then((_) async {
      final file = _resolveFile();
      await file.parent.create(recursive: true);
      final tmp = File('${file.path}.${DateTime.now().microsecondsSinceEpoch}.$seq.tmp');
      final encoded = const JsonEncoder.withIndent('  ').convert(prefs.toJson());
      await tmp.writeAsString(encoded, flush: true);
      await tmp.rename(file.path);
    });
    return _writeChain;
  }
}
