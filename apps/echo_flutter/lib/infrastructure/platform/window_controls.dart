import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Native Linux frameless GTK3 window controls bridge (`echo/window_controls`).
class EchoWindowControls {
  EchoWindowControls._();

  static const MethodChannel _channel = MethodChannel('echo/window_controls');

  /// Returns `true` when running on Linux desktop where the native titlebar is stripped.
  static bool get isSupported => !kIsWeb && Platform.isLinux;

  static Future<void> minimize() async {
    if (!isSupported) return;
    try {
      await _channel.invokeMethod<bool>('minimize');
    } on MissingPluginException {
      // No-op in headless widget tests.
    }
  }

  static Future<bool> toggleMaximize() async {
    if (!isSupported) return false;
    try {
      return await _channel.invokeMethod<bool>('toggleMaximize') ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  static Future<bool> isMaximized() async {
    if (!isSupported) return false;
    try {
      return await _channel.invokeMethod<bool>('isMaximized') ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  static Future<void> close() async {
    if (!isSupported) return;
    try {
      await _channel.invokeMethod<bool>('close');
    } on MissingPluginException {
      // No-op in headless widget tests.
    }
  }

  static Future<void> startDrag() async {
    if (!isSupported) return;
    try {
      await _channel.invokeMethod<bool>('startDrag');
    } on MissingPluginException {
      // No-op in headless widget tests.
    }
  }
}
