import 'dart:async';
import 'dart:convert';
import 'dart:io' show Directory, File, Platform;

import 'package:flutter/foundation.dart';

/// Maximum permitted byte size for a single external `.echolang.json` pack (1 MiB).
const int kMaxLangPackBytes = 1024 * 1024;

/// Maximum permitted string entries in an external language pack.
const int kMaxLangPackEntries = 10000;

/// Immutable language pack parsed from built-in dictionaries or external `.echolang.json` files.
@immutable
class LangPack {
  const LangPack({
    required this.code,
    required this.name,
    required this.fallback,
    required this.strings,
    required this.isBuiltIn,
    this.sourcePath,
  });

  /// Parses and validates an external `.echolang.json` file.
  factory LangPack.fromJsonString(String rawJson, {String? sourcePath}) {
    if (utf8.encode(rawJson).length > kMaxLangPackBytes) {
      throw const FormatException('Language pack exceeds 1 MiB safety limit');
    }
    final dynamic decoded = jsonDecode(rawJson);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('Language pack root must be a JSON object');
    }
    final version = decoded['schemaVersion'];
    if (version != 1) {
      throw FormatException('Unsupported language pack schemaVersion: $version (expected 1)');
    }
    final code = (decoded['code'] as String? ?? '').trim();
    final name = (decoded['name'] as String? ?? '').trim();
    if (code.isEmpty || !RegExp(r'^[a-zA-Z0-9_-]{2,24}$').hasMatch(code)) {
      throw FormatException('Invalid language code: $code');
    }
    if (name.isEmpty) {
      throw const FormatException('Language pack name must not be empty');
    }
    final fallback = (decoded['fallback'] as String? ?? 'zh-CN').trim();
    final rawStrings = decoded['strings'];
    if (rawStrings is! Map<String, dynamic>) {
      throw const FormatException('Language pack missing strings object');
    }
    if (rawStrings.length > kMaxLangPackEntries) {
      throw const FormatException('Language pack exceeds maximum entry limit');
    }
    final parsed = <String, String>{};
    for (final entry in rawStrings.entries) {
      parsed[entry.key] = entry.value.toString();
    }
    return LangPack(
      code: code,
      name: name,
      fallback: fallback.isEmpty ? 'zh-CN' : fallback,
      strings: Map<String, String>.unmodifiable(parsed),
      isBuiltIn: false,
      sourcePath: sourcePath,
    );
  }

  final String code;
  final String name;
  final String fallback;
  final Map<String, String> strings;
  final bool isBuiltIn;
  final String? sourcePath;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'schemaVersion': 1,
        'code': code,
        'name': name,
        'fallback': fallback,
        'strings': strings,
      };
}

/// Active string resolver with automatic fallback chain (`active -> fallback -> zh-CN -> key`)
/// and safe `{placeholder}` interpolation.
@immutable
class EchoStrings {
  const EchoStrings({
    required this.activePack,
    this.fallbackPack,
    required this.basePack,
  });

  final LangPack activePack;
  final LangPack? fallbackPack;
  final LangPack basePack;

  String get code => activePack.code;

  /// Resolves localized text for [key] and replaces `{name}` placeholders using [params].
  String t(String key, [Map<String, Object> params = const {}]) {
    var template =
        activePack.strings[key] ?? fallbackPack?.strings[key] ?? basePack.strings[key] ?? key;
    if (params.isNotEmpty) {
      for (final entry in params.entries) {
        template = template.replaceAll('{${entry.key}}', entry.value.toString());
      }
    }
    return template;
  }
}

/// Manages built-in (`zh-CN`, `en-US`) and hot-loaded external `.echolang.json` language packs
/// under `~/.config/echo/langs/` (Windows: `%APPDATA%\echo\langs\`).
class LangPackStore {
  LangPackStore({Directory? customDir}) : _dirOverride = customDir;

  final Directory? _dirOverride;

  /// Resolves the external language pack directory.
  Directory resolveDirectory() {
    if (_dirOverride != null) return _dirOverride;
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
    return Directory('$baseDir/echo/langs');
  }

  String get directoryPath => resolveDirectory().path;

  /// Loads built-in packs merged with any external `.echolang.json` files found on disk.
  /// External packs with a matching `code` cleanly override the corresponding built-in pack.
  Future<List<LangPack>> loadAllPacks() async {
    final byCode = <String, LangPack>{
      builtInZhCn.code: builtInZhCn,
      builtInEnUs.code: builtInEnUs,
    };

    final dir = resolveDirectory();
    try {
      if (await dir.exists()) {
        await for (final entity in dir.list(followLinks: false)) {
          if (entity is! File) continue;
          final lower = entity.path.toLowerCase();
          if (!lower.endsWith('.echolang.json') && !lower.endsWith('.json')) continue;
          try {
            final raw = await entity.readAsString();
            final pack = LangPack.fromJsonString(raw, sourcePath: entity.path);
            // If overriding a built-in pack, merge strings so partial overrides keep defaults.
            final existing = byCode[pack.code];
            if (existing != null) {
              byCode[pack.code] = LangPack(
                code: pack.code,
                name: pack.name,
                fallback: pack.fallback,
                strings: Map<String, String>.unmodifiable({
                  ...existing.strings,
                  ...pack.strings,
                }),
                isBuiltIn: false,
                sourcePath: entity.path,
              );
            } else {
              byCode[pack.code] = pack;
            }
          } on Object {
            // Skip malformed external pack without crashing startup.
          }
        }
      }
    } on Object {
      // Directory read failure falls back cleanly to built-in packs.
    }

    return List<LangPack>.unmodifiable(byCode.values);
  }

  /// Validates and atomically writes an external `.echolang.json` pack to the hot-load directory.
  Future<LangPack> saveExternalPack(String rawJson) async {
    final pack = LangPack.fromJsonString(rawJson);
    final dir = resolveDirectory();
    await dir.create(recursive: true);
    final target = File('${dir.path}/${pack.code}.echolang.json');
    final tmp = File('${target.path}.tmp');
    final formatted = const JsonEncoder.withIndent('  ').convert(pack.toJson());
    await tmp.writeAsString(formatted, flush: true);
    await tmp.rename(target.path);
    return LangPack(
      code: pack.code,
      name: pack.name,
      fallback: pack.fallback,
      strings: pack.strings,
      isBuiltIn: false,
      sourcePath: target.path,
    );
  }

  /// Exports a starter `.echolang.json` template into the hot-load directory for translators.
  Future<File> exportTemplateFile({String baseCode = 'en-US'}) async {
    final dir = resolveDirectory();
    await dir.create(recursive: true);
    final source = baseCode == 'zh-CN' ? builtInZhCn : builtInEnUs;
    final target = File('${dir.path}/custom-template.echolang.json');
    final template = LangPack(
      code: 'custom',
      name: 'Custom Language (Editable)',
      fallback: source.code,
      strings: source.strings,
      isBuiltIn: false,
      sourcePath: target.path,
    );
    final encoded = const JsonEncoder.withIndent('  ').convert(template.toJson());
    await target.writeAsString(encoded, flush: true);
    return target;
  }

  /// Watches `~/.config/echo/langs/` for file modifications to trigger live hot-reload.
  Stream<void> watchChanges() async* {
    final dir = resolveDirectory();
    try {
      if (!await dir.exists()) {
        await dir.create(recursive: true);
      }
      await for (final event in dir.watch()) {
        final lower = event.path.toLowerCase();
        if (lower.endsWith('.echolang.json') || lower.endsWith('.json')) {
          yield null;
        }
      }
    } on Object {
      // Watching is best-effort on platforms where directory watch is restricted.
    }
  }

  /// Resolves the best matching [EchoStrings] given an optional preferred [localeCode]
  /// (null = system locale) and the current catalog [packs].
  static EchoStrings resolve({
    required List<LangPack> packs,
    required String? preferredCode,
    required String systemLanguageTag,
  }) {
    LangPack? findByCode(String code) {
      final norm = code.toLowerCase().replaceAll('_', '-');
      for (final p in packs) {
        if (p.code.toLowerCase() == norm) return p;
      }
      final prefix = norm.split('-').first;
      for (final p in packs) {
        if (p.code.toLowerCase().split('-').first == prefix) return p;
      }
      return null;
    }

    final targetCode = (preferredCode != null && preferredCode.isNotEmpty)
        ? preferredCode
        : systemLanguageTag;
    final active = findByCode(targetCode) ?? builtInZhCn;
    final fallback = findByCode(active.fallback);
    return EchoStrings(
      activePack: active,
      fallbackPack: fallback,
      basePack: builtInZhCn,
    );
  }

  /// Built-in Simplified Chinese dictionary (`zh-CN`).
  static const LangPack builtInZhCn = LangPack(
    code: 'zh-CN',
    name: '简体中文',
    fallback: 'en-US',
    isBuiltIn: true,
    strings: {
      'app.title': 'ECHO v2.1',
      'common.cancel': '取消',
      'common.confirm': '确认',
      'common.delete': '删除',
      'common.create': '创建',
      'common.close': '关闭',
      'common.search': '搜索',
      'common.copy': '复制',
      'common.copied': '已复制到剪贴板',
      'common.save': '保存',
      'common.send': '发送',
      'common.settings': '设置',
      'common.resetDefault': '重置默认',
      'common.online': '在线',
      'common.revoke': '吊销',
      'folder.all': '全部',
      'folder.dm': '私聊',
      'folder.group': '群组',
      // Auth
      'auth.titleAdd': '添加或切换账号',
      'auth.header': 'ECHO 抗量子端到端加密通讯',
      'auth.subtitle': 'OPAQUE 零知识认证与本地 SQLCipher 加密金库，账号严格区分大小写，并自动完成节点工作量证明（PoW）。',
      'auth.tabLogin': '登录',
      'auth.tabRegister': '注册',
      'auth.tabRecover': '恢复与扫码',
      'auth.knownAccountsHint': '本机已注册账号（点击填充，仍需输入主密码解锁金库）',
      'auth.accountIdLabel': '通用账号 (uid@node_host，区分大小写)',
      'auth.passwordLoginLabel': '主密码 (OPAQUE 零知识验证)',
      'auth.loginBusy': '正在完成 OPAQUE 握手与服务端工作量证明...',
      'auth.loginButton': '登录并解锁加密金库',
      'auth.firstTimeHint': '首次使用请切换到上方「注册」标签创建你的首个抗量子账号。',
      'auth.usernameLabel': '用户名 (如 Alice，严格区分大小写)',
      'auth.nodeHostLabel': '归属节点域名 (如 echo.example.org)',
      'auth.passwordRegLabel': '主密码 (至少 8 位)',
      'auth.passwordConfirmLabel': '确认主密码',
      'auth.passwordMismatch': '两次输入的主密码不一致',
      'auth.emailOtpToggle': '节点开启了邮箱验证码',
      'auth.emailOtpSummary': '零留存设计：验证码仅存热存储 5 分钟，验证即销毁，冷库绝不记录邮箱',
      'auth.emailOtpLabel': '6 位邮箱验证码',
      'auth.inviteCodeLabel': '服主邀请码（若节点开启邀请制时填写）',
      'auth.registerBusy': '正在计算服务端工作量证明并生成抗量子金库...',
      'auth.registerButton': '注册账号并生成 24 词助记词',
      'auth.qrMethodTitle': '方式一：扫码接入（已有旧设备在线）',
      'auth.qrUriLabel': '粘贴旧设备配对 URI (echo://pair?...)',
      'auth.qrPairButton': '通过配对通道接入本机',
      'auth.recoverMethodTitle': '方式二：密码 + 24 词 BIP-39 助记词恢复',
      'auth.passwordPlainLabel': '主密码',
      'auth.mnemonicLabel': '24 个 BIP-39 助记词（空格分隔）',
      'auth.recoverBusy': '正在经 Argon2id 解密根密钥备份...',
      'auth.recoverButton': '恢复账号并解锁本地金库',
      'auth.backupTitle': '请离线抄写 24 词 BIP-39 恢复助记词',
      'auth.backupDesc': '账号 {accountId} 已在 Rust 原生层完成 OPAQUE 注册并创建 SQLCipher 加密数据库。下列 24 词仅本次显示，请离线纸质保存：',
      'auth.backupConfirm': '我已妥善抄写并保存全部 24 个助记词',
      'auth.enterMain': '进入 ECHO 主界面',
      // Home shell
      'home.emptyPrompt': '点击左侧「新建」或选择会话开始端到端加密通讯',
      'home.newConvTooltip': '新建加密会话',
      'home.newConvTitle': '新建端到端加密会话',
      'home.newConvPeerDm': '对方通用账号 (uid@node_host)',
      'home.newConvPeerGroup': '群组标识 (如 core@echo.local)',
      'home.newConvRemark': '会话备注名称（可选）',
      'home.newConvIsGroup': '创建为 PQ-MLS 群组会话',
      'home.newConvCreate': '创建会话',
      'home.deleteConvTooltip': '删除会话',
      'home.deleteConvTitle': '删除会话',
      'home.deleteConvConfirm': '确定删除会话「{title}」并清除其本地加密聊天记录吗？',
      'home.addAccountTooltip': '登录 / 注册新账号',
      'home.topologyTooltip': '自适应覆盖网与功耗策略',
      'home.devicesTooltip': '多设备管理与扫码接入',
      'home.settingsTooltip': '设置（语言、液体玻璃、字体、主题配色与账号）',
      'home.composerHint': '输入端到端加密消息（经抗量子加密投递到对端节点）...',
      'home.msgStored': '已送达',
      'home.msgSending': '发送中',
      'home.sendFailed': '发送失败：{error}',
      'home.syncTooltip': '立即同步节点新消息',
      'home.loadFailed': '加载消息失败：{error}',
      'home.detailTitle': '会话安全与路由详情',
      'home.detailCryptoTitle': '当前四维加密组合',
      'home.detailCryptoStats': '握手 ~{handshakeKb} KB · 标签 +{tagBytes} B',
      'home.detailCryptoEdit': '自由勾选算法 / 重协商',
      'home.detailRouteTitle': '覆盖网路径',
      'home.searchHint': '搜索会话或加密消息 (Ctrl+K)...',
      'home.searchResultsHeader': 'SQLCipher 密文全文检索 ({count})',
      'home.searchEmpty': '未找到匹配消息',
      'home.pinConv': '置顶会话',
      'home.unpinConv': '取消置顶',
      'home.renameConv': '修改备注',
      'home.renameConvTitle': '修改会话备注',
      'home.renameConvHint': '输入新的会话备注名称',
      'home.dateToday': '今天',
      'home.dateYesterday': '昨天',
      'home.reply': '引用回复',
      'home.replyingTo': '回复 {name}：{preview}',
      'home.recall': '撤回 / 删除',
      'home.recalledToast': '消息已本地撤回并写入防复活墓碑',
      'home.jumpToBottom': '回到底部',
      'home.attachTooltip': '发送加密图片或文件',
      'home.attachTitle': '发送端到端加密附件',
      'home.attachPathLabel': '本地文件路径 (支持 PNG/JPG/WebP/PDF/TXT，上限 220 KiB)',
      'home.attachCaptionLabel': '附言说明（可选）',
      'home.attachSendBtn': '加密并发送附件',
      'home.composerMultiHint': '输入端到端加密消息（Enter 发送 · Shift+Enter 换行 · 支持 Markdown）...',
      'home.nodeOnline': '节点在线：{host} ({rtt} ms)',
      'home.nodeOffline': '节点离线：{host}',
      'home.copyAccountId': '复制我的通用账号',
      'home.emptyTitle': '端到端抗量子加密通道已就绪',
      'home.emptyCardSubtitle': '将下方通用账号发给好友，或点击新建加密会话开始安全对话。',
      'home.shortcutsHint': '快捷键：Ctrl+K 搜索 · Ctrl+N 新建会话 · Ctrl+, 设置 · Esc 收起面板',
      'home.syncedToast': '已从节点同步 {count} 条加密消息',
      'home.detailTabSecurity': '安全',
      'home.detailTabMedia': '媒体',
      'home.detailTabSearch': '查找',
      'home.detailFingerprintTitle': '抗量子安全指纹核验',
      'home.detailFingerprintVerified': '已与对端节点公钥交叉核验',
      'home.detailFingerprintLocal': '本地离线指纹（对端暂未在线核验）',
      'home.detailSasLabel': '短核验码 (SAS)',
      'home.detailDisappearingTitle': '阅后即焚自动销毁',
      'home.ttlOff': '关闭',
      'home.ttl5m': '5 分钟',
      'home.ttl1h': '1 小时',
      'home.ttl24h': '24 小时',
      'home.ttl7d': '7 天',
      'home.detailMediaEmpty': '当前会话暂无共享图片或文件',
      'home.detailInChatSearchHint': '在当前会话内查找关键词...',
      'home.codeCopy': '复制代码',
      // Advanced IM features (Folders, Drafts, Edit/Forward/Pin, Calls, MLS, WASM, Backup)
      'home.folderAll': '全部',
      'home.folderUnread': '未读',
      'home.folderDirect': '单聊',
      'home.folderGroup': '群聊',
      'home.folderAdd': '新建分组',
      'home.folderAddTitle': '新建会话分组',
      'home.folderAddHint': '输入分组名称（例如 工作、家人）',
      'home.folderAssign': '移至分组',
      'home.draftBadge': '[草稿]',
      'home.mutedBadge': '已静音',
      'home.muteChat': '静音通知',
      'home.unmuteChat': '取消静音',
      'home.typingLabel': '对方正在输入...',
      'home.editedTag': '已编辑',
      'home.deliveredTag': '已送达',
      'home.readTag': '已读',
      'home.groupRelayHopTag': '经 {hops} 跳转发',
      'home.sentTag': '已送达',
      'home.forwardedTag': '转发自 {from}',
      'home.msgEdit': '编辑',
      'home.msgForward': '转发',
      'home.msgPin': '置顶消息',
      'home.msgUnpin': '取消置顶消息',
      'home.editingBanner': '正在编辑消息',
      'home.pinnedBanner': '置顶消息',
      'home.forwardTitle': '转发消息到其他会话',
      'home.forwardedOk': '消息已加密转发到 {title}',
      'home.editedOk': '消息已更新并同步至对端',
      'home.pickFileBtn': '选择本地文件',
      'home.pasteImageBtn': '粘贴截图',
      'home.pasteNoImage': '剪贴板中未检测到 PNG 图片',
      'home.exportFileBtn': '解密另存为',
      'home.exportedOk': '已解密并保存至：{path}',
      'home.attachHintLarge': '支持图片/文件加密分片传输（上限 32 MiB）',
      'home.switchAccountTitle': '切换 / 添加账号',
      'home.switchAccountAdd': '登录其他账号',
      'home.savedMessagesBtn': '收藏夹',
      'home.detailTabGroup': '群组',
      'home.groupEpochLabel': 'PQ-MLS 纪元：Epoch {epoch} · 共 {count} 位成员',
      'home.groupAnnouncementTitle': '群公告',
      'home.groupAnnouncementHint': '输入加密群公告...',
      'home.groupAnnouncementSave': '发布公告',
      'home.groupAnnouncementSaved': '群公告已加密同步给全体成员',
      'home.groupRelayToggleTitle': '群消息成员多跳转发',
      'home.groupRelayToggleSummary': '成员收到群消息后自动加密跳转转发给未触达成员（防环去重）',
      'home.groupRelaySaved': '已更新群多跳转发设置',
      'home.groupMembersTitle': '群成员列表',
      'home.groupAddMemberHint': '输入要邀请的通用账号（uid@host）',
      'home.groupAddMemberBtn': '邀请入群',
      'home.groupRemoveBtn': '移出',
      'home.groupMemberAdded': '已邀请 {member}，PQ-MLS 纪元轮换至 Epoch {epoch}',
      'home.groupMemberRemoved': '已移出 {member}，完成 PCS 密钥轮换（Epoch {epoch}）',
      'home.callVoiceBtn': '语音通话',
      'home.callVideoBtn': '视频通话',
      'home.callRingingOut': '正在加密呼叫 {peer}...',
      'home.callRingingIn': '收到来自 {peer} 的加密通话',
      'home.callActive': 'SFrame 端到端加密通话中 · {peer}',
      'home.callSasLabel': '通话核验词 (SAS)：{words}',
      'home.callCodecMeta': '{audio} / {video} · 已验证 {frames} 个 SFrame 加密帧',
      'home.callAnswer': '接听',
      'home.callHangup': '挂断',
      'home.callRekey': '轮转密钥',
      'home.callMuteMic': '静音',
      'home.callUnmuteMic': '取消静音',
      'home.callSpeakerOn': '扬声器开',
      'home.callSpeakerOff': '扬声器关',
      'home.railMods': '模组',
      'home.wasmSlashHint': '发起投票 (/poll)',
      'home.wasmPollTitle': '通过 WASM 沙箱发起加密投票',
      'home.wasmPollQuestionHint': '输入投票问题',
      'home.wasmPollOptionsHint': '输入选项，用 | 分隔（例如 方案A | 方案B | 方案C）',
      'home.wasmPollSend': '生成加密投票卡片',
      'home.autoLockedToast': '闲置超时，已自动锁定并清零内存会话',
      // WASM Mods Page
      'mods.title': 'WASM 沙箱模组中心',
      'mods.subtitle': '所有模组运行在严格能力白名单与内存/CPU Fuel 限额内，仅允许输出原生白名单卡片。',
      'mods.installedTitle': '已安装模组',
      'mods.builtInBadge': '内置',
      'mods.customBadge': '自定义',
      'mods.quotaMeta': '内存上限 {mem} MiB · Fuel 预算 {fuel} · 命令：{cmds}',
      'mods.installTitle': '导入模组清单 (.echomod.json)',
      'mods.installHint': '粘贴 ModManifest JSON（强制 ABI v2 且内存 <= 16 MiB）',
      'mods.installBtn': '校验并安装模组',
      'mods.installedOk': '模组 {name} 已通过沙箱校验并安装',
      'mods.removeBtn': '卸载',
      // Privacy, Auto-lock, Backup & Security Audit in Settings
      'settings.catPrivacy': '隐私与备份',
      'settings.sectionPrivacy': '自动锁屏、桌面通知与加密备份',
      'settings.autoLockLabel': '闲置自动锁屏（清零内存金库）',
      'settings.autoLockOff': '关闭',
      'settings.autoLock5m': '5 分钟',
      'settings.autoLock15m': '15 分钟',
      'settings.autoLock30m': '30 分钟',
      'settings.desktopNotifyTitle': '桌面系统通知',
      'settings.desktopNotifySummary': '收到未静音会话的新加密消息时推送系统提醒',
      'settings.backupSectionTitle': '全量加密金库快照 (.echobak)',
      'settings.backupPassHint': '设置/输入备份加密口令（至少 8 位）',
      'settings.backupExportBtn': '导出加密备份',
      'settings.backupImportBtn': '导入加密备份',
      'settings.backupExported': '已导出 {count} 条消息至加密备份：{path}',
      'settings.backupImported': '已从加密备份合并恢复 {count} 条消息',
      'settings.auditSectionTitle': '本地加密安全审计日志',
      'settings.auditEmpty': '暂无安全审计记录',
      'settings.auditRefresh': '刷新日志',
      'settings.modsTitle': 'WASM 沙箱模组管理',
      'settings.modsSummary': '管理本地 WASM 模组权限、内存/Fuel 限额与斜杠命令',
      // Localized UI keys for modular HomeShell / Sidebar / ChatStage / Search / Color Presets
      'home.railChats': '消息',
      'home.railTopology': '拓扑',
      'home.railDevices': '设备',
      'home.filterHint': '筛选会话...',
      'home.globalSearchTooltip': '全局密文搜索 (Ctrl+K)',
      'home.globalSearchTitle': '本地加密全文检索',
      'home.globalSearchHint': '输入关键词检索所有本地加密消息...',
      'home.globalSearchEmpty': '未找到匹配的加密消息',
      'home.newChatTooltip': '新建会话或群聊 (Ctrl+N)',
      'home.newChatTitle': '新建端到端加密会话',
      'home.newChatTypeDirect': '单聊',
      'home.newChatTypeGroup': '群聊',
      'home.newChatPeerHint': '输入对方通用账号（例如 bob@127.0.0.1:7443）',
      'home.newChatGroupSlugHint': '输入群组标识（例如 team-pqc）',
      'home.newChatTitleHint': '会话显示名称（可选）',
      'home.newChatCta': '发起新加密会话',
      'home.noConversations': '当前分组暂无会话',
      'home.emptySubtitle': '所有消息均在本地经抗量子混合加密后再发往节点，服务端无法读取任何明文。',
      'home.copyId': '复制账号',
      'home.copiedToast': '已复制到剪贴板',
      'home.nodeChecking': '正在检测节点连接状态...',
      'home.syncFound': '已同步 {count} 条新加密消息',
      'home.syncUpToDate': '已是最新状态',
      'home.syncFailed': '同步失败：{error}',
      'home.pinChat': '置顶会话',
      'home.unpinChat': '取消置顶',
      'home.renameChat': '重命名会话',
      'home.renameHint': '输入新的会话名称',
      'home.deleteChat': '删除会话',
      'home.deleteChatConfirm': '确定永久删除会话「{title}」及其本地加密聊天记录吗？',
      'home.pinnedTag': '置顶',
      'home.mutedTag': '静音',
      'home.ttlTag': '阅后即焚',
      'home.cryptoBtn': '加密策略',
      'home.emptyMessages': '暂无消息，发送第一条端到端加密消息吧',
      'home.jumpBottom': '回到底部',
      'home.msgCopy': '复制文本',
      'home.msgReply': '引用回复',
      'home.msgRecall': '撤回并删除',
      'home.attachPathHint': '输入本地文件路径（支持图片或任意文件）',
      'home.attachCaptionHint': '附言说明（可选）',
      'mods.fillTemplateBtn': '填充示例模板',
      'settings.colorBlue': '晴空蓝',
      'settings.colorTeal': '翡翠青',
      'settings.colorViolet': '暮光紫',
      'settings.colorAmber': '琥珀金',
      'settings.colorCrimson': '绯红',
      'settings.colorCyan': '极光青',
      'settings.colorRose': '玫瑰粉',
      'settings.colorIndigo': '靛蓝',
      'settings.uiScaleSection': '全局界面等比例缩放（推荐，统一缩放布局、图标、按钮与文字）',
      'settings.uiScaleLabel': '全局界面缩放：{percent}%',
      'settings.uiScaleDesc': '整体按比例缩放所有组件、边距、图标与文字，保持界面协调统一；下方文字缩放可用于独立微调。',
      'home.modMenuTooltip': '已启用的 WASM 模组命令 (/)',
      'home.modCmdDialogTitle': '执行模组命令：{name} ({cmd})',
      'home.modCmdArgsHint': '输入命令参数',
      'home.modCmdSend': '生成加密卡片并发送',
      'home.modHintPoll': '格式：问题 | 选项1 | 选项2（例如：今晚吃什么 | 火锅 | 烤肉 | 拉面）',
      'home.modHintTodo': '格式：清单标题 | 任务1 | 任务2（例如：发版清单 | 跑单测 | 编译产物 | 同步文档）',
      'home.modHintMeet': '格式：会议主题 | 时间 | 地点或方式（例如：架构评审 | 明晚 20:00 | 加密语音）',
      'home.modHintCalc': '格式：纯离线安全数学表达式（例如：(128 + 64) * 2.5 / 4）',
      'home.modHintRoll': '格式：掷骰如 2d6，或抽签如 方案A | 方案B | 方案C',
      'home.modHintCustom': '格式：输入该模组所需参数（直接传入沙箱命令）',
      // Settings
      'settings.catLang': '多语言',
      'settings.catEffects': '组件效果',
      'settings.catFont': '字体显示',
      'settings.catTheme': '外观主题',
      'settings.catSecurity': '安全与网络',
      'settings.catAccount': '账号管理',
      'settings.wallpaperLabel': '聊天背景质感（纯本地绘制，零外链）',
      'settings.wallpaperNone': '纯色',
      'settings.wallpaperAurora': '极光',
      'settings.wallpaperGrid': '微网格',
      'settings.wallpaperMesh': '弥散',
      'settings.sectionLang': '多语言与热加载语言包 (.echolang.json)',
      'settings.langSystem': '跟随系统',
      'settings.langDirHint': '热加载目录（放入 .echolang.json 自动生效）：{path}',
      'settings.langRescan': '重新扫描语言包',
      'settings.langExportTemplate': '导出翻译模板',
      'settings.langPasteHint': '粘贴 .echolang.json 内容立即热加载（支持覆盖内置语种）',
      'settings.langImportBtn': '校验并热加载语言包',
      'settings.langReloaded': '已重新扫描语言包，当前共 {count} 套可用语言',
      'settings.langExported': '已导出翻译模板到：{path}',
      'settings.langImported': '已热加载语言包：{name} ({code})',
      'settings.langImportError': '语言包校验失败：{error}',
      'settings.langExternalTag': '外部',
      'settings.hexInvalid': '请输入合法的 6 位十六进制颜色，例如 #4EA4F6',
      'settings.hexApplied': '已应用并保存自定义主题色 {hex}',
      'settings.themeApplied': 'Rust 侧主题校验通过，已立即生效并持久化保存',
      'settings.themeError': '主题包校验失败：{error}',
      'settings.themeReset': '已恢复默认动态主题',
      'settings.sectionGlass': '组件视觉效果（液体玻璃与圆角，实时持久化）',
      'settings.glassEnableTitle': '启用 HyperOS 4 液体玻璃材质',
      'settings.glassEnableSummary': '为顶栏、输入框、认证面板与详情卡片启用 GPU 折射模糊与高光描边',
      'settings.glassPresetLabel': '玻璃材质预设',
      'settings.glassPresetThin': '轻透',
      'settings.glassPresetStandard': '标准',
      'settings.glassPresetFrosted': '磨砂',
      'settings.glassPresetVivid': '折射高光',
      'settings.glassBlurLabel': '模糊半径：{dp} dp',
      'settings.glassAlphaLabel': '玻璃表面不透明度：{percent}%',
      'settings.glassStrokeTitle': '玻璃边缘高光描边',
      'settings.glassStrokeSummary': '增强液态玻璃轮廓层次感',
      'settings.cornerRadiusLabel': '组件圆角半径：{dp} dp',
      'settings.resetEffects': '恢复默认效果',
      'settings.glassPreviewOn': 'HyperOS 4 液体玻璃预览 ({preset})',
      'settings.glassPreviewOff': '纯色卡片模式（液体玻璃已关闭）',
      'settings.glassPreviewMeta': '模糊 {blur}dp · 不透明度 {alpha}% · 圆角 {radius}dp',
      'settings.sectionFont': '字体与显示（自动持久化保存）',
      'settings.fontScaleLabel': '全局字体缩放：{percent}%',
      'settings.fontPreview': '预览文字：ECHO v2.1 端到端抗量子加密消息显示效果（当前缩放 {percent}%）。',
      'settings.sectionTheme': '外观模式与主题配色（Monet 动态取色）',
      'settings.modeDark': '深色模式',
      'settings.modeLight': '浅色模式',
      'settings.modeSystem': '跟随系统',
      'settings.seedColorLabel': '主题强调色（当前 {hex}）',
      'settings.customHexHint': '自定义色值 (如 #20C997)',
      'settings.applyHex': '应用色值',
      'settings.importThemeTitle': '导入声明式主题包 (.echotheme.json)',
      'settings.importThemeHint': '粘贴 .echotheme.json 内容（Rust 侧严格校验，严禁外链与 url()）',
      'settings.applyThemeBtn': '校验并应用主题包',
      'settings.clearThemeBtn': '清除自定义主题包',
      'settings.sectionSecurity': '安全、加密与覆盖网',
      'settings.defaultCryptoTitle': '全局默认四维多选加密策略',
      'settings.flagSecureTitle': '防截屏与最近任务预览保护 (FLAG_SECURE)',
      'settings.flagSecureSummary': '持久化生效，开启后阻止系统截屏与应用切换器泄露聊天界面',
      'settings.topologyTitle': '自适应覆盖网路由与功耗策略',
      'settings.topologySummary': '配置直连 / 网状多跳 / 树状 / 混合拓扑与四档电源协作',
      'settings.devicesTitle': '多设备管理与扫码接入',
      'settings.devicesSummary': '查看当前账号名下设备、生成配对二维码或远程吊销',
      'settings.sectionAccount': '账号管理',
      'settings.addAccountTitle': '登录或注册新账号',
      'settings.addAccountSummary': '支持多账号同时在线、OPAQUE 零知识注册与助记词恢复',
      'settings.logoutTitle': '锁定并退出当前账号 ({accountId})',
      'settings.logoutSummary': '清零内存中的 SQLCipher 与密钥会话并返回认证界面',
      // Topology & Devices
      'topology.title': '自适应覆盖网路由与功耗策略',
      'topology.sectionCanvas': '实时连接拓扑图（联系人与群组）',
      'topology.refreshCanvas': '刷新拓扑图',
      'topology.canvasEmpty': '登录后将在此实时绘制本机与所有联系人、群组的连接路径。',
      'topology.canvasSummary': '当前拓扑：{nodes} 个节点 · {edges} 条链路（支持滚轮缩放、拖拽及点击查看详情）',
      'topology.legendHome': '归属节点中继',
      'topology.legendDirect': '直连优先',
      'topology.legendFederation': '跨节点联邦',
      'topology.legendGroupHop': '群成员多跳转发',
      'topology.sectionLive': '实时链路与簇拓扑状态',
      'topology.sectionPolicy': '覆盖网拓扑策略 (TopologyPolicy)',
      'topology.sectionPower': '四档电源与协作策略 (MobilePowerMeshPolicy)',
      'topology.currentLink': '当前链路：{label} ({rtt} ms)',
      'topology.path': '路径：{path}',
      'topology.natInfo': 'NAT 画像：{nat} · IPv6 {ipv6}',
      'topology.available': '可用',
      'topology.unavailable': '不可用',
      'topology.clusterInfo': '簇 ID：{id} ({role}) · 树角色：{tree}',
      'topology.clusterGw': '簇网关 GW',
      'topology.clusterMember': '簇成员',
      'topology.forwarded': '已为信任域转发密文流量：{mib} MiB (Not an Exit Node)',
      'topology.loadError': '路由状态读取失败：{error}',
      'topology.policyAutoTitle': 'Auto 自动决策 (推荐)',
      'topology.policyAutoSummary': '直连优先 -> 网状多跳 -> 树状 / 网树混合 -> 离线信箱',
      'topology.policyDirectTitle': 'PreferDirect 仅直连',
      'topology.policyDirectSummary': '仅使用直连，失败回退归属节点中继，不经第三方设备',
      'topology.policyMeshTitle': 'MeshMultiHop 网状多跳',
      'topology.policyMeshSummary': 'Babel 距离矢量 + 洋葱盲电路，支持 IP 隐私护盾 (>=2 跳)',
      'topology.policyTreeTitle': 'Tree 树状分发',
      'topology.policyTreeSummary': 'RSTP 风格无环广播树 + Gossip 补缺，极省电',
      'topology.policyHybridTitle': 'Hybrid 网树混合',
      'topology.policyHybridSummary': '簇内低延迟全互联 + 簇间网关树骨干',
      'topology.powerEcoTitle': 'Eco 极致省电',
      'topology.powerEcoSummary': '仅前台保活，锁屏走离线信箱，纯叶子零转发',
      'topology.powerSmartTitle': 'Smart 智能均衡 (默认)',
      'topology.powerSmartSummary': '前台与插电 Wi-Fi 保活，电池锁屏收缩',
      'topology.powerAlwaysOnTitle': 'Always-On Direct 常驻直连',
      'topology.powerAlwaysOnSummary': 'Android 前台服务 + WakeLock 全天候保活与牵线',
      'topology.powerFullMeshTitle': 'Full Mesh Node 全功能节点',
      'topology.powerFullMeshSummary': '全天候承担网状中转、树干与盲中继 (仅信任域)',
      'devices.title': '多设备管理与扫码接入',
      'devices.qrTitle': '扫码接入新设备 (零密码输入 + 历史直传)',
      'devices.qrDesc': '使用 X25519 + ML-KEM-768 临时通道与 4 位 SAS 核验，由 AccountRootKey 签发独立设备证书。',
      'devices.qrButton': '生成临时配对二维码 (TTL 120s)',
      'devices.approveUriLabel': '粘贴新设备的 echo://pair?... 配对 URI',
      'devices.approveButton': '批准配对并加密迁移',
      'devices.approveSuccess': '已上传加密迁移包，请核对 6 词 SAS：{sas}',
      'devices.listTitle': '账号 {accountId} 名下设备',
      'devices.currentTag': '(本机)',
      'devices.fingerprint': '指纹',
      'devices.qrConfirm': '确认生成新设备扫码接入凭证 (TTL 120 秒)',
      'devices.revokeConfirm': '确认签发 DeviceRevocationCert 并立即踢出设备 {name}',
      // Crypto Quiz
      'crypto.title': '四维多选题式自由加密配置',
      'crypto.subtitle': '每道题组独立勾选 1~4 项算法；预设仅为快捷打勾模板，AEAD 支持调整套娃顺序。',
      'crypto.tplCompact': '极速',
      'crypto.tplBalanced': '均衡',
      'crypto.tplFortress': '堡垒',
      'crypto.tplHeterogeneous': '异构全选',
      'crypto.tierClassical': '仅经典（无抗量子）',
      'crypto.tierHybrid': '标准抗量子混合',
      'crypto.tierMultiPqc': '多重异构抗量子',
      'crypto.dashboardTitle': '实时成本与安全仪表盘 · {tier}',
      'crypto.dashboardStats': '预计握手包: {kb} KB | 消息标签开销: +{tag} B | 估算耗时: ~{ms} ms',
      'crypto.downgradeWarning': '安全提示：检测到策略降级或删减算法，提交时需通过生物识别确认，并在聊天流记录不可删除的红色变更告警。',
      'crypto.downgradeConfirm': '确认降级会话加密组合并生成原策略全票签名',
      'crypto.groupKem': '题组 A：密钥协商 KEM（N 路并联锁，1-out-of-N 安全）',
      'crypto.groupSig': '题组 B：数字签名 SIG（m-of-m 全票通过，严禁剥离）',
      'crypto.groupAead': '题组 C：对称加密 AEAD（p 层洋葱套娃，支持调整内外顺序）',
      'crypto.groupKdf': '题组 D：密钥派生 KDF（q 路链式 Multi-PRF 混合）',
      'crypto.handshakeEst': '握手 ~{bytes} B',
      'crypto.layerIndex': '第 {n} 层',
      'crypto.apply': '应用四维多选加密策略',
      'crypto.applyDowngrade': '经全票签名确认并应用降级',
      'crypto.applying': '正在重协商...',
    },
  );

  /// Built-in English dictionary (`en-US`).
  static const LangPack builtInEnUs = LangPack(
    code: 'en-US',
    name: 'English',
    fallback: 'zh-CN',
    isBuiltIn: true,
    strings: {
      'app.title': 'ECHO v2.1',
      'common.cancel': 'Cancel',
      'common.confirm': 'Confirm',
      'common.delete': 'Delete',
      'common.create': 'Create',
      'common.close': 'Close',
      'common.search': 'Search',
      'common.copy': 'Copy',
      'common.copied': 'Copied to clipboard',
      'common.save': 'Save',
      'common.send': 'Send',
      'common.settings': 'Settings',
      'common.resetDefault': 'Reset',
      'common.online': 'Online',
      'common.revoke': 'Revoke',
      'folder.all': 'All',
      'folder.dm': 'Direct',
      'folder.group': 'Groups',
      // Auth
      'auth.titleAdd': 'Add or Switch Account',
      'auth.header': 'ECHO Post-Quantum E2EE Messenger',
      'auth.subtitle': 'OPAQUE zero-knowledge auth with local SQLCipher vault. Usernames are strictly case-sensitive and automatically solve node PoW challenges.',
      'auth.tabLogin': 'Sign In',
      'auth.tabRegister': 'Register',
      'auth.tabRecover': 'Recover / Pair',
      'auth.knownAccountsHint': 'Local accounts on this device (tap to fill; password still required)',
      'auth.accountIdLabel': 'Universal Account (uid@node_host, case-sensitive)',
      'auth.passwordLoginLabel': 'Master Password (OPAQUE Zero-Knowledge)',
      'auth.loginBusy': 'Running OPAQUE handshake & server PoW...',
      'auth.loginButton': 'Sign In & Unlock Vault',
      'auth.firstTimeHint': 'New to ECHO? Switch to Register above to create your first post-quantum account.',
      'auth.usernameLabel': 'Username (e.g. Alice, strictly case-sensitive)',
      'auth.nodeHostLabel': 'Home Node Host (e.g. echo.example.org)',
      'auth.passwordRegLabel': 'Master Password (min 8 chars)',
      'auth.passwordConfirmLabel': 'Confirm Master Password',
      'auth.passwordMismatch': 'Passwords do not match',
      'auth.emailOtpToggle': 'Node requires email verification code',
      'auth.emailOtpSummary': 'Zero-retention: OTP lives in ephemeral memory for 5 min and is never written to cold DB',
      'auth.emailOtpLabel': '6-digit verification code',
      'auth.inviteCodeLabel': 'Operator invite code (if required by node)',
      'auth.registerBusy': 'Solving server PoW & generating post-quantum vault...',
      'auth.registerButton': 'Register & Generate 24-Word Mnemonic',
      'auth.qrMethodTitle': 'Option 1: QR Pairing (with an online existing device)',
      'auth.qrUriLabel': 'Paste pairing URI (echo://pair?...)',
      'auth.qrPairButton': 'Pair This Device',
      'auth.recoverMethodTitle': 'Option 2: Password + 24-Word BIP-39 Mnemonic Recovery',
      'auth.passwordPlainLabel': 'Master Password',
      'auth.mnemonicLabel': '24 BIP-39 words (space-separated)',
      'auth.recoverBusy': 'Decrypting root key backup via Argon2id...',
      'auth.recoverButton': 'Recover Account & Unlock Vault',
      'auth.backupTitle': 'Write Down Your 24-Word BIP-39 Recovery Mnemonic',
      'auth.backupDesc': 'Account {accountId} is registered via OPAQUE with a local SQLCipher vault. These 24 words are shown only once:',
      'auth.backupConfirm': 'I have safely written down all 24 recovery words',
      'auth.enterMain': 'Enter ECHO',
      // Home shell
      'home.emptyPrompt': 'Click New Conversation on the left or pick a chat to start encrypted messaging',
      'home.newConvTooltip': 'New Encrypted Conversation',
      'home.newConvTitle': 'New Encrypted Conversation',
      'home.newConvPeerDm': 'Peer Universal Account (uid@node_host)',
      'home.newConvPeerGroup': 'Group Identifier (e.g. core@echo.local)',
      'home.newConvRemark': 'Display Name (optional)',
      'home.newConvIsGroup': 'Create as PQ-MLS Group Chat',
      'home.newConvCreate': 'Create',
      'home.deleteConvTooltip': 'Delete Conversation',
      'home.deleteConvTitle': 'Delete Conversation',
      'home.deleteConvConfirm': 'Delete conversation "{title}" and purge its local encrypted message history?',
      'home.addAccountTooltip': 'Sign In / Register Another Account',
      'home.topologyTooltip': 'Adaptive Overlay Routing & Power Policy',
      'home.devicesTooltip': 'Device Management & QR Pairing',
      'home.settingsTooltip': 'Settings (Language, Liquid Glass, Font, Theme, Account)',
      'home.composerHint': 'Type an E2EE message (delivered over PQC sealed envelope)...',
      'home.msgStored': 'Delivered',
      'home.msgSending': 'Sending',
      'home.sendFailed': 'Send failed: {error}',
      'home.syncTooltip': 'Sync incoming messages from node',
      'home.loadFailed': 'Failed to load messages: {error}',
      'home.detailTitle': 'Session Security & Routing',
      'home.detailCryptoTitle': 'Active 4D Crypto Policy',
      'home.detailCryptoStats': 'Handshake ~{handshakeKb} KB · Tag +{tagBytes} B',
      'home.detailCryptoEdit': 'Configure Algorithms / Renegotiate',
      'home.detailRouteTitle': 'Overlay Route Path',
      'home.searchHint': 'Search chats or encrypted messages (Ctrl+K)...',
      'home.searchResultsHeader': 'SQLCipher Encrypted Search ({count})',
      'home.searchEmpty': 'No matching messages',
      'home.pinConv': 'Pin Chat',
      'home.unpinConv': 'Unpin Chat',
      'home.renameConv': 'Rename',
      'home.renameConvTitle': 'Rename Conversation',
      'home.renameConvHint': 'Enter a new display name',
      'home.dateToday': 'Today',
      'home.dateYesterday': 'Yesterday',
      'home.reply': 'Reply',
      'home.replyingTo': 'Replying to {name}: {preview}',
      'home.recall': 'Recall / Delete',
      'home.recalledToast': 'Message recalled and tombstoned locally',
      'home.jumpToBottom': 'Latest',
      'home.attachTooltip': 'Send encrypted image or file',
      'home.attachTitle': 'Send E2EE Attachment',
      'home.attachPathLabel': 'Local file path (PNG/JPG/WebP/PDF/TXT, max 220 KiB)',
      'home.attachCaptionLabel': 'Caption (optional)',
      'home.attachSendBtn': 'Encrypt & Send File',
      'home.composerMultiHint': 'Type an E2EE message (Enter to send · Shift+Enter newline · Markdown)...',
      'home.nodeOnline': 'Node Online: {host} ({rtt} ms)',
      'home.nodeOffline': 'Node Offline: {host}',
      'home.copyAccountId': 'Copy My Universal Account',
      'home.emptyTitle': 'Post-Quantum E2EE Channel Ready',
      'home.emptyCardSubtitle': 'Share your universal account below or start a new encrypted conversation.',
      'home.shortcutsHint': 'Shortcuts: Ctrl+K Search · Ctrl+N New Chat · Ctrl+, Settings · Esc Dismiss',
      'home.syncedToast': 'Synced {count} new encrypted message(s)',
      'home.detailTabSecurity': 'Security',
      'home.detailTabMedia': 'Media',
      'home.detailTabSearch': 'Find',
      'home.detailFingerprintTitle': 'Post-Quantum Safety Fingerprint',
      'home.detailFingerprintVerified': 'Verified against peer node identity key',
      'home.detailFingerprintLocal': 'Local fingerprint (peer node offline)',
      'home.detailSasLabel': 'Short Auth Code (SAS)',
      'home.detailDisappearingTitle': 'Disappearing Messages',
      'home.ttlOff': 'Off',
      'home.ttl5m': '5 min',
      'home.ttl1h': '1 hour',
      'home.ttl24h': '24 hours',
      'home.ttl7d': '7 days',
      'home.detailMediaEmpty': 'No shared images or files yet',
      'home.detailInChatSearchHint': 'Filter messages in this chat...',
      'home.codeCopy': 'Copy code',
      // Advanced IM features (Folders, Drafts, Edit/Forward/Pin, Calls, MLS, WASM, Backup)
      'home.folderAll': 'All',
      'home.folderUnread': 'Unread',
      'home.folderDirect': 'Direct',
      'home.folderGroup': 'Groups',
      'home.folderAdd': 'New Folder',
      'home.folderAddTitle': 'Create Conversation Folder',
      'home.folderAddHint': 'Enter folder name (e.g. Work, Family)',
      'home.folderAssign': 'Move to Folder',
      'home.draftBadge': '[Draft]',
      'home.mutedBadge': 'Muted',
      'home.muteChat': 'Mute',
      'home.unmuteChat': 'Unmute',
      'home.typingLabel': 'Typing...',
      'home.editedTag': 'Edited',
      'home.deliveredTag': 'Delivered',
      'home.readTag': 'Read',
      'home.groupRelayHopTag': 'Relayed {hops} hops',
      'home.sentTag': 'Delivered',
      'home.forwardedTag': 'Forwarded from {from}',
      'home.msgEdit': 'Edit',
      'home.msgForward': 'Forward',
      'home.msgPin': 'Pin Message',
      'home.msgUnpin': 'Unpin Message',
      'home.editingBanner': 'Editing message',
      'home.pinnedBanner': 'Pinned',
      'home.forwardTitle': 'Forward Message To',
      'home.forwardedOk': 'Message forwarded E2EE to {title}',
      'home.editedOk': 'Message updated and synced to peer',
      'home.pickFileBtn': 'Browse File',
      'home.pasteImageBtn': 'Paste Image',
      'home.pasteNoImage': 'No PNG image found in clipboard',
      'home.exportFileBtn': 'Decrypt & Save As',
      'home.exportedOk': 'Decrypted and saved to: {path}',
      'home.attachHintLarge': 'Supports chunked E2EE images & files up to 32 MiB',
      'home.switchAccountTitle': 'Switch / Add Account',
      'home.switchAccountAdd': 'Sign in another account',
      'home.savedMessagesBtn': 'Saved',
      'home.detailTabGroup': 'Group',
      'home.groupEpochLabel': 'PQ-MLS Epoch {epoch} · {count} members',
      'home.groupAnnouncementTitle': 'Group Announcement',
      'home.groupAnnouncementHint': 'Enter encrypted group announcement...',
      'home.groupAnnouncementSave': 'Publish',
      'home.groupAnnouncementSaved': 'Group announcement synced E2EE to all members',
      'home.groupRelayToggleTitle': 'Multi-Hop Member Relay',
      'home.groupRelayToggleSummary': 'Members automatically re-encrypt and hop-forward group messages to unreached peers',
      'home.groupRelaySaved': 'Group multi-hop relay setting updated',
      'home.groupMembersTitle': 'Members',
      'home.groupAddMemberHint': 'Universal member account (uid@host)',
      'home.groupAddMemberBtn': 'Add Member',
      'home.groupRemoveBtn': 'Remove',
      'home.groupMemberAdded': 'Added {member}; PQ-MLS rotated to Epoch {epoch}',
      'home.groupMemberRemoved': 'Removed {member}; PCS key rotated to Epoch {epoch}',
      'home.callVoiceBtn': 'Voice Call',
      'home.callVideoBtn': 'Video Call',
      'home.callRingingOut': 'Calling {peer} (SFrame E2EE)...',
      'home.callRingingIn': 'Incoming encrypted call from {peer}',
      'home.callActive': 'SFrame E2EE Call · {peer}',
      'home.callSasLabel': 'Call SAS Words: {words}',
      'home.callCodecMeta': '{audio} / {video} · {frames} verified SFrame packets',
      'home.callAnswer': 'Answer',
      'home.callHangup': 'Hang Up',
      'home.callRekey': 'Rekey',
      'home.callMuteMic': 'Mute Mic',
      'home.callUnmuteMic': 'Unmute Mic',
      'home.callSpeakerOn': 'Speaker On',
      'home.callSpeakerOff': 'Speaker Off',
      'home.railMods': 'Mods',
      'home.wasmSlashHint': 'Poll (/poll)',
      'home.wasmPollTitle': 'Create Encrypted Poll via WASM Sandbox',
      'home.wasmPollQuestionHint': 'Poll question',
      'home.wasmPollOptionsHint': 'Options separated by | (e.g. Option A | Option B | Option C)',
      'home.wasmPollSend': 'Send Encrypted Poll Card',
      'home.autoLockedToast': 'Idle timeout reached; vault locked and zeroized',
      // WASM Mods Page
      'mods.title': 'WASM Sandbox Mods',
      'mods.subtitle': 'All mods run inside strict capability, memory, and CPU fuel quotas with whitelisted native cards only.',
      'mods.installedTitle': 'Installed Mods',
      'mods.builtInBadge': 'Built-in',
      'mods.customBadge': 'Custom',
      'mods.quotaMeta': 'Max RAM {mem} MiB · Fuel {fuel} · Commands: {cmds}',
      'mods.installTitle': 'Install Mod Manifest (.echomod.json)',
      'mods.installHint': 'Paste ModManifest JSON (ABI v2 required, <= 16 MiB RAM)',
      'mods.installBtn': 'Validate & Install Mod',
      'mods.installedOk': 'Mod {name} validated and installed in sandbox',
      'mods.removeBtn': 'Remove',
      // Privacy, Auto-lock, Backup & Security Audit in Settings
      'settings.catPrivacy': 'Privacy & Backup',
      'settings.sectionPrivacy': 'Auto-Lock, Notifications & Encrypted Backup',
      'settings.autoLockLabel': 'Idle Auto-Lock (Zeroize In-Memory Vault)',
      'settings.autoLockOff': 'Off',
      'settings.autoLock5m': '5 min',
      'settings.autoLock15m': '15 min',
      'settings.autoLock30m': '30 min',
      'settings.desktopNotifyTitle': 'Desktop OS Notifications',
      'settings.desktopNotifySummary': 'Send native notification when unmuted messages arrive',
      'settings.backupSectionTitle': 'Encrypted Vault Snapshot (.echobak)',
      'settings.backupPassHint': 'Backup encryption passphrase (min 8 chars)',
      'settings.backupExportBtn': 'Export Encrypted Backup',
      'settings.backupImportBtn': 'Import Encrypted Backup',
      'settings.backupExported': 'Exported {count} messages to encrypted backup: {path}',
      'settings.backupImported': 'Merged {count} messages from encrypted backup',
      'settings.auditSectionTitle': 'Local Encrypted Security Audit Log',
      'settings.auditEmpty': 'No security audit events recorded yet',
      'settings.auditRefresh': 'Refresh Log',
      'settings.modsTitle': 'WASM Sandbox Mods',
      'settings.modsSummary': 'Manage local WASM mod permissions, RAM/Fuel quotas & slash commands',
      // Localized UI keys for modular HomeShell / Sidebar / ChatStage / Search / Color Presets
      'home.railChats': 'Chats',
      'home.railTopology': 'Route',
      'home.railDevices': 'Devices',
      'home.filterHint': 'Filter chats...',
      'home.globalSearchTooltip': 'Global Encrypted Search (Ctrl+K)',
      'home.globalSearchTitle': 'Encrypted Full-Text Search',
      'home.globalSearchHint': 'Search across all local encrypted messages...',
      'home.globalSearchEmpty': 'No matching encrypted messages found',
      'home.newChatTooltip': 'New Chat or Group (Ctrl+N)',
      'home.newChatTitle': 'New Encrypted Conversation',
      'home.newChatTypeDirect': 'Direct',
      'home.newChatTypeGroup': 'Group',
      'home.newChatPeerHint': 'Peer universal account (e.g. bob@127.0.0.1:7443)',
      'home.newChatGroupSlugHint': 'Group identifier (e.g. team-pqc)',
      'home.newChatTitleHint': 'Display name (optional)',
      'home.newChatCta': 'Start New Encrypted Chat',
      'home.noConversations': 'No conversations in this folder',
      'home.emptySubtitle': 'All messages are post-quantum E2EE sealed locally before leaving your device.',
      'home.copyId': 'Copy ID',
      'home.copiedToast': 'Copied to clipboard',
      'home.nodeChecking': 'Checking node connectivity...',
      'home.syncFound': 'Synced {count} new encrypted messages',
      'home.syncUpToDate': 'Already up to date',
      'home.syncFailed': 'Sync failed: {error}',
      'home.pinChat': 'Pin Chat',
      'home.unpinChat': 'Unpin Chat',
      'home.renameChat': 'Rename Chat',
      'home.renameHint': 'Enter new conversation name',
      'home.deleteChat': 'Delete Chat',
      'home.deleteChatConfirm': 'Permanently delete "{title}" and purge its local encrypted history?',
      'home.pinnedTag': 'PIN',
      'home.mutedTag': 'MUTE',
      'home.ttlTag': 'TTL',
      'home.cryptoBtn': 'Crypto',
      'home.emptyMessages': 'No messages yet. Send the first E2EE message.',
      'home.jumpBottom': 'Jump to Bottom',
      'home.msgCopy': 'Copy',
      'home.msgReply': 'Reply',
      'home.msgRecall': 'Recall & Delete',
      'home.attachPathHint': 'Local file path (image or any file)',
      'home.attachCaptionHint': 'Caption (optional)',
      'mods.fillTemplateBtn': 'Fill Template',
      'settings.colorBlue': 'Blue',
      'settings.colorTeal': 'Teal',
      'settings.colorViolet': 'Violet',
      'settings.colorAmber': 'Amber',
      'settings.colorCrimson': 'Crimson',
      'settings.colorCyan': 'Cyan',
      'settings.colorRose': 'Rose',
      'settings.colorIndigo': 'Indigo',
      'settings.uiScaleSection': 'Global UI Proportional Scale (Recommended — scales layout, icons, buttons & text together)',
      'settings.uiScaleLabel': 'Global UI Scale: {percent}%',
      'settings.uiScaleDesc': 'Uniformly scales all widgets, padding, icons, and text together for consistent proportions. Use Font Scale below for text-only fine-tuning.',
      'home.modMenuTooltip': 'Enabled WASM Mod Commands (/)',
      'home.modCmdDialogTitle': 'Run Mod Command: {name} ({cmd})',
      'home.modCmdArgsHint': 'Enter command arguments',
      'home.modCmdSend': 'Generate & Send Encrypted Card',
      'home.modHintPoll': 'Format: Question | Option 1 | Option 2',
      'home.modHintTodo': 'Format: Checklist Title | Task 1 | Task 2',
      'home.modHintMeet': 'Format: Topic | Time | Location',
      'home.modHintCalc': 'Format: Offline safe arithmetic expression, e.g. (128 + 64) * 2.5',
      'home.modHintRoll': 'Format: Dice like 2d6, or raffle draw like Option A | Option B | Option C',
      'home.modHintCustom': 'Format: Enter arguments for this sandboxed slash command',
      // Settings
      'settings.catLang': 'Language',
      'settings.catEffects': 'Visual Effects',
      'settings.catFont': 'Typography',
      'settings.catTheme': 'Appearance',
      'settings.catSecurity': 'Security & Net',
      'settings.catAccount': 'Account',
      'settings.wallpaperLabel': 'Chat Canvas Wallpaper (Procedural Local, Zero External URLs)',
      'settings.wallpaperNone': 'Solid',
      'settings.wallpaperAurora': 'Aurora',
      'settings.wallpaperGrid': 'Grid',
      'settings.wallpaperMesh': 'Mesh',
      'settings.sectionLang': 'Language & Hot-Loaded Language Packs (.echolang.json)',
      'settings.langSystem': 'Follow System',
      'settings.langDirHint': 'Hot-load directory (drop .echolang.json for live reload): {path}',
      'settings.langRescan': 'Rescan Packs',
      'settings.langExportTemplate': 'Export Template',
      'settings.langPasteHint': 'Paste .echolang.json to hot-load immediately (can override built-in packs)',
      'settings.langImportBtn': 'Validate & Hot-Load Pack',
      'settings.langReloaded': 'Rescanned language packs: {count} available',
      'settings.langExported': 'Exported translator template to: {path}',
      'settings.langImported': 'Hot-loaded language pack: {name} ({code})',
      'settings.langImportError': 'Language pack validation failed: {error}',
      'settings.langExternalTag': 'External',
      'settings.hexInvalid': 'Please enter a valid 6-digit hex color, e.g. #4EA4F6',
      'settings.hexApplied': 'Applied and saved custom accent color {hex}',
      'settings.themeApplied': 'Theme validated in Rust, applied, and persisted',
      'settings.themeError': 'Theme validation failed: {error}',
      'settings.themeReset': 'Restored default dynamic theme',
      'settings.sectionGlass': 'Component Visual Effects (Liquid Glass & Corners, Persisted)',
      'settings.glassEnableTitle': 'Enable HyperOS 4 Liquid Glass',
      'settings.glassEnableSummary': 'GPU refraction blur and specular rim stroke for headers, composer, auth & detail cards',
      'settings.glassPresetLabel': 'Glass Material Preset',
      'settings.glassPresetThin': 'Thin',
      'settings.glassPresetStandard': 'Standard',
      'settings.glassPresetFrosted': 'Frosted',
      'settings.glassPresetVivid': 'Vivid',
      'settings.glassBlurLabel': 'Blur Radius: {dp} dp',
      'settings.glassAlphaLabel': 'Surface Opacity: {percent}%',
      'settings.glassStrokeTitle': 'Specular Rim Stroke',
      'settings.glassStrokeSummary': 'Highlight glass edges for surface separation',
      'settings.cornerRadiusLabel': 'Component Corner Radius: {dp} dp',
      'settings.resetEffects': 'Reset Effects',
      'settings.glassPreviewOn': 'HyperOS 4 Liquid Glass Preview ({preset})',
      'settings.glassPreviewOff': 'Solid Card Mode (Liquid Glass Disabled)',
      'settings.glassPreviewMeta': 'Blur {blur}dp · Opacity {alpha}% · Radius {radius}dp',
      'settings.sectionFont': 'Typography & Display (Persisted)',
      'settings.fontScaleLabel': 'Global Font Scale: {percent}%',
      'settings.fontPreview': 'Preview: ECHO v2.1 post-quantum E2EE message text at {percent}% scale.',
      'settings.sectionTheme': 'Appearance & Monet Theme Color',
      'settings.modeDark': 'Dark',
      'settings.modeLight': 'Light',
      'settings.modeSystem': 'System',
      'settings.seedColorLabel': 'Accent Seed Color ({hex})',
      'settings.customHexHint': 'Custom hex (e.g. #20C997)',
      'settings.applyHex': 'Apply Hex',
      'settings.importThemeTitle': 'Import Declarative Theme Pack (.echotheme.json)',
      'settings.importThemeHint': 'Paste .echotheme.json (validated in Rust; external URLs forbidden)',
      'settings.applyThemeBtn': 'Validate & Apply Theme',
      'settings.clearThemeBtn': 'Reset Custom Theme',
      'settings.sectionSecurity': 'Security, Crypto & Overlay Network',
      'settings.defaultCryptoTitle': 'Default 4D Multi-Select Crypto Policy',
      'settings.flagSecureTitle': 'Screen Capture Protection (FLAG_SECURE)',
      'settings.flagSecureSummary': 'Persisted; blocks screenshots and recents preview leakage',
      'settings.topologyTitle': 'Adaptive Overlay Routing & Power Policy',
      'settings.topologySummary': 'Direct / Mesh Multi-Hop / Tree / Hybrid topology & 4-tier power policy',
      'settings.devicesTitle': 'Device Management & QR Pairing',
      'settings.devicesSummary': 'Inspect active devices, create QR pairing offers, or revoke remotely',
      'settings.sectionAccount': 'Account',
      'settings.addAccountTitle': 'Sign In or Register Another Account',
      'settings.addAccountSummary': 'Multi-account support with OPAQUE auth and mnemonic recovery',
      'settings.logoutTitle': 'Lock & Sign Out ({accountId})',
      'settings.logoutSummary': 'Zeroize in-memory SQLCipher & key session and return to auth screen',
      // Topology & Devices
      'topology.title': 'Adaptive Overlay Routing & Power Policy',
      'topology.sectionCanvas': 'Live Connection Topology (Contacts & Groups)',
      'topology.refreshCanvas': 'Refresh topology',
      'topology.canvasEmpty': 'Sign in to view live connection paths to all contacts and groups.',
      'topology.canvasSummary': 'Topology: {nodes} nodes · {edges} links (scroll to zoom, drag to pan, click nodes for details)',
      'topology.legendHome': 'Home Node Relay',
      'topology.legendDirect': 'Direct Prefer',
      'topology.legendFederation': 'Cross-Node Federation',
      'topology.legendGroupHop': 'Group Multi-Hop Relay',
      'topology.sectionLive': 'Live Link & Cluster Telemetry',
      'topology.sectionPolicy': 'Overlay Topology Strategy (TopologyPolicy)',
      'topology.sectionPower': '4-Tier Power & Collaboration Policy',
      'topology.currentLink': 'Current Link: {label} ({rtt} ms)',
      'topology.path': 'Path: {path}',
      'topology.natInfo': 'NAT Profile: {nat} · IPv6 {ipv6}',
      'topology.available': 'Available',
      'topology.unavailable': 'Unavailable',
      'topology.clusterInfo': 'Cluster ID: {id} ({role}) · Tree Role: {tree}',
      'topology.clusterGw': 'Cluster GW',
      'topology.clusterMember': 'Cluster Member',
      'topology.forwarded': 'Ciphertext forwarded for trust domain: {mib} MiB (Not an Exit Node)',
      'topology.loadError': 'Failed to load route status: {error}',
      'topology.policyAutoTitle': 'Auto Decision (Recommended)',
      'topology.policyAutoSummary': 'Direct First -> Mesh Multi-Hop -> Tree / Hybrid -> Offline Mailbox',
      'topology.policyDirectTitle': 'PreferDirect Only',
      'topology.policyDirectSummary': 'Direct links only; falls back to home node relay without third-party hops',
      'topology.policyMeshTitle': 'MeshMultiHop Overlay',
      'topology.policyMeshSummary': 'Babel distance-vector + onion blind circuits with IP shield (>=2 hops)',
      'topology.policyTreeTitle': 'Tree Distribution',
      'topology.policyTreeSummary': 'RSTP loop-free broadcast tree + Gossip repair, ultra-low power',
      'topology.policyHybridTitle': 'Hybrid Mesh-Tree',
      'topology.policyHybridSummary': 'Low-latency intra-cluster mesh + inter-cluster gateway tree backbone',
      'topology.powerEcoTitle': 'Eco Power Saving',
      'topology.powerEcoSummary': 'Foreground only; offline mailbox when locked; pure leaf zero forwarding',
      'topology.powerSmartTitle': 'Smart Balanced (Default)',
      'topology.powerSmartSummary': 'Active in foreground & plugged Wi-Fi; shrinks on battery lock',
      'topology.powerAlwaysOnTitle': 'Always-On Direct',
      'topology.powerAlwaysOnSummary': 'Android foreground service + WakeLock for continuous direct reachability',
      'topology.powerFullMeshTitle': 'Full Mesh Node',
      'topology.powerFullMeshSummary': '24/7 mesh forwarding, tree trunk, and blind relay (trust domain only)',
      'devices.title': 'Device Management & QR Pairing',
      'devices.qrTitle': 'Pair New Device via QR (Zero Password + Direct History)',
      'devices.qrDesc': 'Uses ephemeral X25519 + ML-KEM-768 channel with SAS verification and AccountRootKey certificate signing.',
      'devices.qrButton': 'Generate Ephemeral Pairing QR (TTL 120s)',
      'devices.approveUriLabel': 'Paste new device echo://pair?... URI',
      'devices.approveButton': 'Approve & Upload Encrypted Migration',
      'devices.approveSuccess': 'Encrypted migration uploaded. Verify 6-word SAS: {sas}',
      'devices.listTitle': 'Devices for {accountId}',
      'devices.currentTag': '(This device)',
      'devices.fingerprint': 'FP',
      'devices.qrConfirm': 'Confirm generating ephemeral device pairing offer (TTL 120s)',
      'devices.revokeConfirm': 'Confirm issuing DeviceRevocationCert to revoke {name}',
      // Crypto Quiz
      'crypto.title': 'Four-Dimensional Multi-Select Crypto Policy',
      'crypto.subtitle': 'Select 1..4 algorithms independently per dimension; presets only pre-fill checkboxes; AEAD layers are reorderable.',
      'crypto.tplCompact': 'Compact',
      'crypto.tplBalanced': 'Balanced',
      'crypto.tplFortress': 'Fortress',
      'crypto.tplHeterogeneous': 'Heterogeneous',
      'crypto.tierClassical': 'Classical Only (No PQC)',
      'crypto.tierHybrid': 'Standard PQC Hybrid',
      'crypto.tierMultiPqc': 'Multi-Heterogeneous PQC',
      'crypto.dashboardTitle': 'Live Cost & Security Dashboard · {tier}',
      'crypto.dashboardStats': 'Handshake: ~{kb} KB | Tag Overhead: +{tag} B | Est. Time: ~{ms} ms',
      'crypto.downgradeWarning': 'Security Notice: Policy downgrade detected. Requires biometric confirmation and logs an indelible red alert in chat.',
      'crypto.downgradeConfirm': 'Confirm downgrading conversation crypto policy with all-must-pass signatures',
      'crypto.groupKem': 'Dimension A: Key Encapsulation KEM (N-way parallel lock)',
      'crypto.groupSig': 'Dimension B: Digital Signatures SIG (m-of-m all-must-pass)',
      'crypto.groupAead': 'Dimension C: Symmetric AEAD (p-layer reorderable onion)',
      'crypto.groupKdf': 'Dimension D: Key Derivation KDF (q-way chained Multi-PRF)',
      'crypto.handshakeEst': 'Handshake ~{bytes} B',
      'crypto.layerIndex': 'Layer {n}',
      'crypto.apply': 'Apply 4D Multi-Select Policy',
      'crypto.applyDowngrade': 'Confirm Downgrade with All-Must-Pass Signatures',
      'crypto.applying': 'Renegotiating...',
    },
  );
}
