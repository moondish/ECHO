import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../application/models.dart';

/// Native platform channel bridge for Android foreground service keepalive (`WakeLock`/`WifiLock`),
/// `FLAG_SECURE` screen capture protection, and presence-challenge hooks (`WP-7C`).
class EchoPlatformServices {
  EchoPlatformServices._();

  static const MethodChannel _channel = MethodChannel('org.echo.client/platform');

  /// Synchronizes the Android foreground keepalive service with [PowerMeshPolicyTier].
  /// Only `alwaysOnDirect` and `fullMeshNode` activate persistent foreground notification + WakeLock.
  static Future<void> syncPowerForegroundService(PowerMeshPolicyTier tier) async {
    final enable =
        tier == PowerMeshPolicyTier.alwaysOnDirect || tier == PowerMeshPolicyTier.fullMeshNode;
    try {
      await _channel.invokeMethod<void>('setForegroundKeepalive', <String, Object>{
        'enabled': enable,
        'tier': tier.name,
      });
    } on MissingPluginException {
      // Desktop platforms do not require Android foreground services.
    }
  }

  /// Toggles Android `FLAG_SECURE` to prevent screenshots and recents preview leakage (PLAN §11.2).
  static Future<void> setScreenSecurityFlag(bool enabled) async {
    try {
      await _channel.invokeMethod<void>('setFlagSecure', <String, Object>{
        'enabled': enabled,
      });
    } on MissingPluginException {
      // No-op on platforms without WindowManager FLAG_SECURE.
    }
  }

  /// Returns Android private `context.filesDir` path (or `null` on desktop platforms).
  static Future<String?> getAppFilesDir() async {
    try {
      return await _channel.invokeMethod<String>('getFilesDir');
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  /// Requests native biometric/PIN presence confirmation before high-risk operations
  /// (mnemonic export, device approval, crypto policy downgrade, mod privilege grant).
  ///
  /// - Android: system screen-lock credential (`KeyguardManager`) via the native channel.
  /// - Desktop (no native channel): an explicit modal confirmation dialog rendered by Flutter,
  ///   so the call can never silently succeed. If no [context] is available the request
  ///   **fails closed** (returns `false`).
  static Future<bool> requestPresenceConfirmation(
    String reason, {
    BuildContext? context,
    String confirmLabel = 'Confirm',
    String cancelLabel = 'Cancel',
  }) async {
    try {
      final result = await _channel.invokeMethod<bool>('confirmPresence', <String, Object>{
        'reason': reason,
      });
      return result ?? false;
    } on MissingPluginException {
      if (context == null || !context.mounted) return false;
      final ok = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => AlertDialog(
          content: Text(reason),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(cancelLabel),
            ),
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              child: Text(confirmLabel),
            ),
          ],
        ),
      );
      return ok ?? false;
    } on PlatformException {
      return false;
    }
  }
}
