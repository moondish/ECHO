import 'dart:io' show Directory, File, Platform, Process;

/// Pure-local desktop utilities (native file picker, save-as dialog, clipboard PNG paste,
/// and OS desktop notifications) with zero external network calls (`PLAN_v2.1.md` §11.2 compliant).
abstract final class EchoDesktopUtils {
  /// Opens the platform's native file selection dialog and returns the selected path,
  /// or `null` if cancelled or unavailable.
  static Future<String?> pickOpenFile({String title = 'Select File'}) async {
    try {
      if (Platform.isLinux) {
        if (await _hasCmd('zenity')) {
          final res = await Process.run('zenity', ['--file-selection', '--title=$title']);
          if (res.exitCode == 0) {
            final p = (res.stdout as String).trim();
            return p.isEmpty ? null : p;
          }
          return null;
        }
        if (await _hasCmd('kdialog')) {
          final res = await Process.run('kdialog', ['--getopenfilename', '.', '--title', title]);
          if (res.exitCode == 0) {
            final p = (res.stdout as String).trim();
            return p.isEmpty ? null : p;
          }
          return null;
        }
      } else if (Platform.isWindows) {
        final res = await Process.run('powershell', [
          '-NoProfile',
          '-Command',
          'Add-Type -AssemblyName System.Windows.Forms; '
              '\$d = New-Object System.Windows.Forms.OpenFileDialog; '
              'if (\$d.ShowDialog() -eq "OK") { Write-Output \$d.FileName }',
        ]);
        if (res.exitCode == 0) {
          final p = (res.stdout as String).trim();
          return p.isEmpty ? null : p;
        }
      }
    } on Object {
      return null;
    }
    return null;
  }

  /// Opens the platform's native Save-As dialog, falling back to `~/Downloads/<suggestedName>`.
  static Future<String?> pickSaveFile({
    required String suggestedName,
    String title = 'Save Decrypted File',
  }) async {
    final safeName = suggestedName.replaceAll(RegExp(r'[/\\:*?"<>|]'), '_');
    final home = Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'] ?? '';
    final defaultDir = home.isNotEmpty ? '$home/Downloads' : Directory.systemTemp.path;
    final defaultPath = '$defaultDir/$safeName';

    try {
      if (Platform.isLinux) {
        if (await _hasCmd('zenity')) {
          final res = await Process.run('zenity', [
            '--file-selection',
            '--save',
            '--confirm-overwrite',
            '--filename=$defaultPath',
            '--title=$title',
          ]);
          if (res.exitCode == 0) {
            final p = (res.stdout as String).trim();
            return p.isEmpty ? null : p;
          }
          return null;
        }
        if (await _hasCmd('kdialog')) {
          final res = await Process.run(
            'kdialog',
            ['--getsavefilename', defaultPath, '--title', title],
          );
          if (res.exitCode == 0) {
            final p = (res.stdout as String).trim();
            return p.isEmpty ? null : p;
          }
          return null;
        }
      } else if (Platform.isWindows) {
        // SECURITY: never interpolate the (attacker-influenced) filename into the PowerShell
        // script text; pass it through an environment variable and read it as data.
        final res = await Process.run(
          'powershell',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            'Add-Type -AssemblyName System.Windows.Forms; '
                '\$d = New-Object System.Windows.Forms.SaveFileDialog; '
                '\$d.FileName = \$env:ECHO_SUGGESTED_NAME; '
                'if (\$d.ShowDialog() -eq \'OK\') { Write-Output \$d.FileName }',
          ],
          environment: <String, String>{'ECHO_SUGGESTED_NAME': safeName},
        );
        if (res.exitCode == 0) {
          final p = (res.stdout as String).trim();
          return p.isEmpty ? null : p;
        }
      }
    } on Object {
      return defaultPath;
    }
    return defaultPath;
  }

  /// Reads a PNG image from the system clipboard (Linux Wayland/X11, Windows PowerShell
  /// `[System.Windows.Forms.Clipboard]::GetImage()`, or macOS `osascript`) and saves it to
  /// a temporary file ready for `sendAttachment`, or returns `null` if none (`WP-20`).
  static Future<String?> readClipboardImageToTempFile() async {
    try {
      final ts = DateTime.now().millisecondsSinceEpoch;
      final outPath = '${Directory.systemTemp.path}${Platform.pathSeparator}echo_clipboard_$ts.png';
      if (Platform.isWindows) {
        final res = await Process.run(
          'powershell',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            'Add-Type -AssemblyName System.Windows.Forms; '
                'Add-Type -AssemblyName System.Drawing; '
                '\$img = [System.Windows.Forms.Clipboard]::GetImage(); '
                'if (\$img -ne \$null) { '
                '\$img.Save(\$env:ECHO_CLIP_OUT, [System.Drawing.Imaging.ImageFormat]::Png); '
                '\$img.Dispose(); Write-Output "OK" }',
          ],
          environment: <String, String>{'ECHO_CLIP_OUT': outPath},
        );
        final f = File(outPath);
        if (res.exitCode == 0 && await f.exists() && await f.length() >= 16) {
          return outPath;
        }
        return null;
      }
      if (Platform.isMacOS) {
        final res = await Process.run('osascript', [
          '-e',
          'on run argv',
          '-e',
          'set outPath to item 1 of argv',
          '-e',
          'set pngData to the clipboard as «class PNGf»',
          '-e',
          'set fRef to open for access (POSIX file outPath) with write permission',
          '-e',
          'write pngData to fRef',
          '-e',
          'close access fRef',
          '-e',
          'end run',
          '--',
          outPath,
        ]);
        final f = File(outPath);
        if (res.exitCode == 0 && await f.exists() && await f.length() >= 16) {
          return outPath;
        }
        return null;
      }
      if (!Platform.isLinux) return null;
      List<int>? bytes;
      if (await _hasCmd('wl-paste')) {
        final typesRes = await Process.run('wl-paste', ['--list-types']);
        if (typesRes.exitCode == 0 && (typesRes.stdout as String).contains('image/png')) {
          final imgRes = await Process.run(
            'wl-paste',
            ['--type', 'image/png'],
            stdoutEncoding: null,
          );
          if (imgRes.exitCode == 0 && imgRes.stdout is List<int>) {
            bytes = imgRes.stdout as List<int>;
          }
        }
      }
      if ((bytes == null || bytes.isEmpty) && await _hasCmd('xclip')) {
        final targets = await Process.run(
          'xclip',
          ['-selection', 'clipboard', '-t', 'TARGETS', '-o'],
        );
        if (targets.exitCode == 0 && (targets.stdout as String).contains('image/png')) {
          final imgRes = await Process.run(
            'xclip',
            ['-selection', 'clipboard', '-t', 'image/png', '-o'],
            stdoutEncoding: null,
          );
          if (imgRes.exitCode == 0 && imgRes.stdout is List<int>) {
            bytes = imgRes.stdout as List<int>;
          }
        }
      }
      if (bytes == null || bytes.length < 16) return null;
      final out = File(outPath);
      await out.writeAsBytes(bytes, flush: true);
      return out.path;
    } on Object {
      return null;
    }
  }

  /// Sends a native OS desktop notification (Linux `notify-send`, Windows `NotifyIcon`,
  /// macOS `osascript` — all untrusted strings passed via env/argv to prevent injection, `WP-20`).
  static Future<void> showDesktopNotification({
    required String title,
    required String body,
  }) async {
    try {
      if (Platform.isLinux) {
        if (await _hasCmd('notify-send')) {
          await Process.run('notify-send', ['-a', 'ECHO', title, body]);
        }
      } else if (Platform.isWindows) {
        await Process.run(
          'powershell',
          [
            '-NoProfile',
            '-NonInteractive',
            '-Command',
            'Add-Type -AssemblyName System.Windows.Forms; '
                '\$n = New-Object System.Windows.Forms.NotifyIcon; '
                '\$n.Icon = [System.Drawing.SystemIcons]::Information; '
                '\$n.Visible = \$true; '
                '\$n.ShowBalloonTip(3500, \$env:ECHO_NOTIF_TITLE, \$env:ECHO_NOTIF_BODY, '
                '[System.Windows.Forms.ToolTipIcon]::Info); '
                'Start-Sleep -Milliseconds 3600; \$n.Dispose()',
          ],
          environment: <String, String>{
            'ECHO_NOTIF_TITLE': title,
            'ECHO_NOTIF_BODY': body,
          },
        );
      } else if (Platform.isMacOS) {
        await Process.run('osascript', [
          '-e',
          'on run argv',
          '-e',
          'display notification (item 2 of argv) with title (item 1 of argv)',
          '-e',
          'end run',
          '--',
          title,
          body,
        ]);
      }
    } on Object {
      // Best-effort notification.
    }
  }

  /// Best-effort deletion of a temporary file (e.g. the clipboard PNG) once it is no longer needed.
  static Future<void> deleteTempFileQuietly(String path) async {
    try {
      final f = File(path);
      if (await f.exists()) await f.delete();
    } on Object {
      // Best-effort cleanup.
    }
  }

  static Future<bool> _hasCmd(String bin) async {
    final res = await Process.run('which', [bin]);
    return res.exitCode == 0;
  }
}
