import 'dart:async';
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io' show Directory, File, Platform;
import 'dart:isolate';
import 'dart:typed_data';

import '../../application/echo_api.dart';
import '../../application/models.dart';

typedef _AllocNative = ffi.Pointer<ffi.Uint8> Function(ffi.Size len);
typedef _AllocDart = ffi.Pointer<ffi.Uint8> Function(int len);

typedef _FreeBytesNative = ffi.Void Function(ffi.Pointer<ffi.Uint8> ptr, ffi.Size len);
typedef _FreeBytesDart = void Function(ffi.Pointer<ffi.Uint8> ptr, int len);

typedef _InitBytesNative = ffi.Int32 Function(ffi.Pointer<ffi.Uint8> ptr, ffi.Size len);
typedef _InitBytesDart = int Function(ffi.Pointer<ffi.Uint8> ptr, int len);

typedef _InvokeBytesNative = ffi.Pointer<ffi.Uint8> Function(
  ffi.Pointer<ffi.Uint8> ptr,
  ffi.Size len,
);
typedef _InvokeBytesDart = ffi.Pointer<ffi.Uint8> Function(
  ffi.Pointer<ffi.Uint8> ptr,
  int len,
);

typedef _ReadChunkBytesNative = ffi.Pointer<ffi.Uint8> Function(
  ffi.Pointer<ffi.Uint8> accPtr,
  ffi.Size accLen,
  ffi.Pointer<ffi.Uint8> chunkPtr,
  ffi.Size chunkLen,
);
typedef _ReadChunkBytesDart = ffi.Pointer<ffi.Uint8> Function(
  ffi.Pointer<ffi.Uint8> accPtr,
  int accLen,
  ffi.Pointer<ffi.Uint8> chunkPtr,
  int chunkLen,
);

/// Top-level entry point for the dedicated background Dart worker [Isolate] that executes
/// all `libecho_bridge` FFI calls (Argon2id, OPAQUE, SQLCipher, and TCP `EchoFrameV2` I/O)
/// completely off the Flutter UI / GTK main thread.
void _bridgeWorkerMain(List<Object?> bootstrap) {
  final initReplyPort = bootstrap[0]! as SendPort;
  final explicitLibPath = bootstrap[1] as String?;
  final dataRootPath = bootstrap[2]! as String;
  final exeDir = bootstrap[3]! as String;
  final cwdPath = bootstrap[4]! as String;

  final ffi.DynamicLibrary lib;
  try {
    lib = _openBridgeLibrary(explicitLibPath, exeDir: exeDir, cwdPath: cwdPath);
  } on Object catch (e) {
    initReplyPort.send(<Object?>[false, e.toString()]);
    return;
  }

  final alloc = lib.lookupFunction<_AllocNative, _AllocDart>('echo_bridge_alloc');
  final freeBytes = lib.lookupFunction<_FreeBytesNative, _FreeBytesDart>('echo_bridge_free_bytes');
  final initBytes = lib.lookupFunction<_InitBytesNative, _InitBytesDart>('echo_bridge_init_bytes');
  final invokeBytes =
      lib.lookupFunction<_InvokeBytesNative, _InvokeBytesDart>('echo_bridge_invoke_bytes');
  final readChunkBytes = lib.lookupFunction<_ReadChunkBytesNative, _ReadChunkBytesDart>(
    'echo_bridge_read_chunk_bytes',
  );

  // Initialize the Rust ProductionEngine on the background worker thread
  try {
    final bytes = utf8.encode(dataRootPath);
    final ptr = alloc(bytes.length);
    if (ptr == ffi.nullptr) {
      throw StateError('echo_bridge_alloc failed');
    }
    try {
      ptr.asTypedList(bytes.length).setAll(0, bytes);
      final status = initBytes(ptr, bytes.length);
      if (status != 0) {
        throw StateError('echo_bridge_init_bytes failed with EchoStatus=$status');
      }
    } finally {
      freeBytes(ptr, bytes.length);
    }
  } on Object catch (e) {
    initReplyPort.send(<Object?>[false, e.toString()]);
    return;
  }

  final commandPort = ReceivePort();
  initReplyPort.send(<Object?>[true, commandPort.sendPort]);

  commandPort.listen((dynamic message) {
    if (message == null) {
      commandPort.close();
      return;
    }
    final req = message as List<Object?>;
    final kind = req[0]! as String;
    final replyPort = req[1]! as SendPort;

    if (kind == 'invoke') {
      final jsonStr = req[2]! as String;
      try {
        final reqBytes = utf8.encode(jsonStr);
        final reqPtr = alloc(reqBytes.length);
        if (reqPtr == ffi.nullptr) {
          throw StateError('echo_bridge_alloc returned null');
        }
        ffi.Pointer<ffi.Uint8> respPtr = ffi.nullptr;
        var respTotalLen = 0;
        try {
          reqPtr.asTypedList(reqBytes.length).setAll(0, reqBytes);
          respPtr = invokeBytes(reqPtr, reqBytes.length);
          if (respPtr == ffi.nullptr) {
            throw StateError('echo_bridge_invoke_bytes returned null');
          }
          final bodyLen = respPtr.cast<ffi.Uint32>().value;
          respTotalLen = 4 + bodyLen;
          final copy = Uint8List.fromList(respPtr.asTypedList(respTotalLen).sublist(4));
          final respStr = utf8.decode(copy);
          replyPort.send(<Object?>[true, respStr]);
        } finally {
          freeBytes(reqPtr, reqBytes.length);
          if (respPtr != ffi.nullptr && respTotalLen > 0) {
            freeBytes(respPtr, respTotalLen);
          }
        }
      } on Object catch (e) {
        replyPort.send(<Object?>[false, e.toString()]);
      }
    } else if (kind == 'read_chunk') {
      final accountId = req[2]! as String;
      final chunkRef = req[3]! as String;
      try {
        final accBytes = utf8.encode(accountId);
        final chunkBytes = utf8.encode(chunkRef);
        final accPtr = alloc(accBytes.length);
        final chunkPtr = alloc(chunkBytes.length);
        ffi.Pointer<ffi.Uint8> outPtr = ffi.nullptr;
        var outTotal = 0;
        try {
          accPtr.asTypedList(accBytes.length).setAll(0, accBytes);
          chunkPtr.asTypedList(chunkBytes.length).setAll(0, chunkBytes);
          outPtr = readChunkBytes(accPtr, accBytes.length, chunkPtr, chunkBytes.length);
          if (outPtr == ffi.nullptr) {
            replyPort.send(<Object?>[true, Uint8List(0)]);
          } else {
            final len = outPtr.cast<ffi.Uint32>().value;
            outTotal = 4 + len;
            final data = Uint8List.fromList(outPtr.asTypedList(outTotal).sublist(4));
            replyPort.send(<Object?>[true, data]);
          }
        } finally {
          freeBytes(accPtr, accBytes.length);
          freeBytes(chunkPtr, chunkBytes.length);
          if (outPtr != ffi.nullptr && outTotal > 0) {
            freeBytes(outPtr, outTotal);
          }
        }
      } on Object catch (e) {
        replyPort.send(<Object?>[false, e.toString()]);
      }
    }
  });
}

ffi.DynamicLibrary _openBridgeLibrary(
  String? explicitPath, {
  required String exeDir,
  required String cwdPath,
}) {
  if (explicitPath != null && explicitPath.isNotEmpty) {
    return ffi.DynamicLibrary.open(explicitPath);
  }
  final candidates = <String>[];
  if (Platform.isLinux) {
    candidates.addAll([
      '$exeDir/lib/libecho_bridge.so',
      '$exeDir/libecho_bridge.so',
      '$cwdPath/../../target/release/libecho_bridge.so',
      '$cwdPath/target/release/libecho_bridge.so',
      'libecho_bridge.so',
    ]);
  } else if (Platform.isWindows) {
    candidates.addAll([
      '$exeDir\\echo_bridge.dll',
      '$cwdPath\\..\\..\\target\\release\\echo_bridge.dll',
      'echo_bridge.dll',
    ]);
  } else if (Platform.isAndroid) {
    candidates.add('libecho_bridge.so');
  } else if (Platform.isMacOS) {
    candidates.addAll(['$exeDir/../Frameworks/libecho_bridge.dylib', 'libecho_bridge.dylib']);
  }

  Object? lastError;
  for (final path in candidates) {
    try {
      if (path.contains('/') || path.contains('\\')) {
        if (!File(path).existsSync()) continue;
      }
      return ffi.DynamicLibrary.open(path);
    } on Object catch (e) {
      lastError = e;
    }
  }
  throw StateError(
    '无法加载原生核心库 libecho_bridge（已尝试 $candidates）。请先编译 Rust 动态库。错误：$lastError',
  );
}

/// Production non-blocking `dart:ffi` adapter binding [EchoApi] to `libecho_bridge`
/// via a dedicated background worker [Isolate].
///
/// Zero mock/demo data and zero UI-thread blocking: every OPAQUE handshake, Argon2id KDF,
/// SQLCipher query, cascaded AEAD seal, and `EchoFrameV2` TCP RPC executes on the worker isolate.
class RealEchoBridgeApi implements EchoApi {
  RealEchoBridgeApi({String? bridgeLibraryPath, String? dataRootPath})
      : _bridgeLibraryPath = (bridgeLibraryPath != null && bridgeLibraryPath.isNotEmpty)
            ? bridgeLibraryPath
            : null,
        _dataRootPath = dataRootPath ?? _defaultDataRoot();

  final String? _bridgeLibraryPath;
  final String _dataRootPath;

  Future<SendPort>? _workerPortFuture;
  Isolate? _workerIsolate;
  Future<SendPort>? _syncWorkerPortFuture;
  Isolate? _syncWorkerIsolate;
  bool _disposed = false;

  final _routeStream = StreamController<RouteStatusView>.broadcast();

  static String _defaultDataRoot() {
    final env = Platform.environment;
    if (Platform.isWindows) {
      final base = env['LOCALAPPDATA'] ?? env['APPDATA'] ?? Directory.systemTemp.path;
      return '$base\\echo';
    }
    final xdg = env['XDG_DATA_HOME'];
    if (xdg != null && xdg.isNotEmpty) return '$xdg/echo';
    final home = env['HOME'];
    if (home != null && home.isNotEmpty) return '$home/.local/share/echo';
    return '${Directory.systemTemp.path}/echo';
  }

  Future<SendPort> _ensureWorker() {
    if (_disposed) {
      return Future<SendPort>.error(StateError('RealEchoBridgeApi has been disposed'));
    }
    return _workerPortFuture ??= _spawnWorker();
  }

  Future<SendPort> _spawnWorker() async {
    final initPort = ReceivePort();
    try {
      final exeDir = File(Platform.resolvedExecutable).parent.path;
      final cwdPath = Directory.current.path;
      _workerIsolate = await Isolate.spawn<List<Object?>>(
        _bridgeWorkerMain,
        <Object?>[
          initPort.sendPort,
          _bridgeLibraryPath,
          _dataRootPath,
          exeDir,
          cwdPath,
        ],
        debugName: 'echo-bridge-ffi-worker',
      );
      final response = await initPort.first as List<Object?>;
      final ok = response[0]! as bool;
      if (!ok) {
        throw StateError((response[1] as String?) ?? 'Failed to initialize libecho_bridge worker');
      }
      return response[1]! as SendPort;
    } on Object {
      _workerPortFuture = null;
      _workerIsolate?.kill(priority: Isolate.immediate);
      _workerIsolate = null;
      rethrow;
    } finally {
      initPort.close();
    }
  }

  Future<SendPort> _ensureSyncWorker() {
    if (_disposed) {
      return Future<SendPort>.error(StateError('RealEchoBridgeApi has been disposed'));
    }
    return _syncWorkerPortFuture ??= _spawnSyncWorker();
  }

  Future<SendPort> _spawnSyncWorker() async {
    // Ensure primary worker initializes the process-global Rust engine first.
    await _ensureWorker();
    final initPort = ReceivePort();
    try {
      final exeDir = File(Platform.resolvedExecutable).parent.path;
      final cwdPath = Directory.current.path;
      _syncWorkerIsolate = await Isolate.spawn<List<Object?>>(
        _bridgeWorkerMain,
        <Object?>[
          initPort.sendPort,
          _bridgeLibraryPath,
          _dataRootPath,
          exeDir,
          cwdPath,
        ],
        debugName: 'echo-bridge-sync-worker',
      );
      final response = await initPort.first as List<Object?>;
      final ok = response[0]! as bool;
      if (!ok) {
        throw StateError((response[1] as String?) ?? 'Failed to initialize sync worker');
      }
      return response[1]! as SendPort;
    } on Object {
      _syncWorkerPortFuture = null;
      _syncWorkerIsolate?.kill(priority: Isolate.immediate);
      _syncWorkerIsolate = null;
      rethrow;
    } finally {
      initPort.close();
    }
  }

  Future<dynamic> _invoke(Map<String, dynamic> payload, {bool useSyncLane = false}) async {
    final sendPort = useSyncLane ? await _ensureSyncWorker() : await _ensureWorker();
    final replyPort = ReceivePort();
    try {
      sendPort.send(<Object?>['invoke', replyPort.sendPort, jsonEncode(payload)]);
      final response = await replyPort.first as List<Object?>;
      final ok = response[0]! as bool;
      if (!ok) {
        throw StateError((response[1] as String?) ?? 'Rust bridge worker error');
      }
      final decoded = jsonDecode(response[1]! as String) as Map<String, dynamic>;
      if (decoded['ok'] != true) {
        throw StateError((decoded['error'] as String?) ?? 'Rust bridge error');
      }
      return decoded['data'];
    } finally {
      replyPort.close();
    }
  }

  AccountSummary _parseAccount(Map<String, dynamic> m) => AccountSummary(
        accountId: m['account_id'] as String,
        displayName: m['display_name'] as String,
        deviceId: m['device_id'] as String,
        nodeHost: m['node_host'] as String,
      );

  RouteStatusView _parseRouteStatus(Map<String, dynamic> m) {
    final badgeStr = m['badge_kind'] as String? ?? 'homeRelay';
    final badge = switch (badgeStr) {
      'mesh' => LinkBadgeKind.mesh,
      'tree' => LinkBadgeKind.tree,
      'hybrid' => LinkBadgeKind.hybrid,
      'homeRelay' => LinkBadgeKind.homeRelay,
      'offlineMailbox' => LinkBadgeKind.offlineMailbox,
      _ => LinkBadgeKind.direct,
    };
    return RouteStatusView(
      badgeKind: badge,
      hopCount: (m['hop_count'] as num?)?.toInt() ?? 0,
      rttMs: (m['rtt_ms'] as num?)?.toInt() ?? 0,
      pathHops: (m['path_hops'] as List<dynamic>? ?? const []).cast<String>(),
      natType: m['nat_type'] as String? ?? 'Unknown',
      ipv6Available: m['ipv6_available'] as bool? ?? false,
      clusterId: m['cluster_id'] as String? ?? 'unconnected',
      isClusterGateway: m['is_cluster_gateway'] as bool? ?? false,
      treeRole: m['tree_role'] as String? ?? '归属节点密文中继',
      forwardedBytes: (m['forwarded_bytes'] as num?)?.toInt() ?? 0,
    );
  }

  MultiSelectPolicyView _parsePolicy(Map<String, dynamic> m) => MultiSelectPolicyView(
        kemAlgs: (m['kem_algs'] as List<dynamic>).map((e) => (e as num).toInt()).toList(),
        sigAlgs: (m['sig_algs'] as List<dynamic>).map((e) => (e as num).toInt()).toList(),
        aeadAlgs: (m['aead_algs'] as List<dynamic>).map((e) => (e as num).toInt()).toList(),
        kdfAlgs: (m['kdf_algs'] as List<dynamic>).map((e) => (e as num).toInt()).toList(),
      );

  ConversationSummary _parseConversation(Map<String, dynamic> m) => ConversationSummary(
        id: m['id'] as String,
        peerId: m['peer_id'] as String? ?? '',
        title: m['title'] as String,
        folder: m['folder'] as String,
        isGroup: m['is_group'] as bool,
        lastPreview: m['last_preview'] as String,
        lastMessageAtMs: (m['last_message_at_ms'] as num?)?.toInt() ?? 0,
        unreadCount: (m['unread_count'] as num?)?.toInt() ?? 0,
        pinned: m['pinned'] as bool? ?? false,
        muted: m['muted'] as bool? ?? false,
        draftText: m['draft_text'] as String? ?? '',
        pinnedMsgId: m['pinned_msg_id'] as String?,
        disappearingTtlSecs: (m['disappearing_ttl_secs'] as num?)?.toInt() ?? 0,
        peerTyping: m['peer_typing'] as bool? ?? false,
        groupEpoch: (m['group_epoch'] as num?)?.toInt() ?? 0,
        groupMemberCount: (m['group_member_count'] as num?)?.toInt() ?? 0,
        groupAnnouncement: m['group_announcement'] as String? ?? '',
        routeStatus: _parseRouteStatus(m['route_status'] as Map<String, dynamic>),
        cryptoPolicy: _parsePolicy(m['crypto_policy'] as Map<String, dynamic>),
      );

  MessageView _parseMessage(Map<String, dynamic> m) => MessageView(
        msgId: m['msg_id'] as String,
        conversationId: m['conversation_id'] as String,
        senderUid: m['sender_uid'] as String,
        senderName: m['sender_name'] as String,
        isOutgoing: m['is_outgoing'] as bool,
        body: m['body'] as String,
        sentAtMs: (m['sent_at_ms'] as num).toInt(),
        delivered: m['delivered'] as bool? ?? true,
        isSystemAlert: m['is_system_alert'] as bool? ?? false,
        expiresAtMs: (m['expires_at_ms'] as num?)?.toInt(),
        attachmentRef: m['attachment_ref'] as String?,
        attachmentName: m['attachment_name'] as String?,
        attachmentMime: m['attachment_mime'] as String?,
        attachmentSize: (m['attachment_size'] as num?)?.toInt(),
        replyToMsgId: m['reply_to_msg_id'] as String?,
        replyToPreview: m['reply_to_preview'] as String?,
        editedAtMs: (m['edited_at_ms'] as num?)?.toInt(),
        deliveredAtMs: (m['delivered_at_ms'] as num?)?.toInt(),
        readAtMs: (m['read_at_ms'] as num?)?.toInt(),
        wasmCardJson: m['wasm_card_json'] as String?,
        wasmModId: m['wasm_mod_id'] as String?,
        forwardedFrom: m['forwarded_from'] as String?,
        relayPath: (m['relay_path'] as List<dynamic>? ?? const []).cast<String>(),
      );

  GroupInfoView _parseGroupInfo(Map<String, dynamic> m) => GroupInfoView(
        conversationId: m['conversation_id'] as String? ?? '',
        title: m['title'] as String? ?? '',
        epoch: (m['epoch'] as num?)?.toInt() ?? 0,
        members: (m['members'] as List<dynamic>? ?? const []).cast<String>(),
        announcement: m['announcement'] as String? ?? '',
        relayEnabled: m['relay_enabled'] as bool? ?? true,
      );

  TopologyGraphView _parseTopologyGraph(Map<String, dynamic> m) => TopologyGraphView(
        accountId: m['account_id'] as String? ?? '',
        homeNodeHost: m['home_node_host'] as String? ?? '',
        topologyMode: m['topology_mode'] as String? ?? 'auto',
        powerPolicy: m['power_policy'] as String? ?? 'smart',
        maxHops: (m['max_hops'] as num?)?.toInt() ?? 4,
        forwardedBytes: (m['forwarded_bytes'] as num?)?.toInt() ?? 0,
        nodes: (m['nodes'] as List<dynamic>? ?? const [])
            .cast<Map<String, dynamic>>()
            .map(
              (n) => TopologyNodeView(
                id: n['id'] as String? ?? '',
                label: n['label'] as String? ?? '',
                subtitle: n['subtitle'] as String? ?? '',
                kind: n['kind'] as String? ?? 'peer',
                online: n['online'] as bool? ?? false,
                rttMs: (n['rtt_ms'] as num?)?.toInt(),
              ),
            )
            .toList(),
        edges: (m['edges'] as List<dynamic>? ?? const [])
            .cast<Map<String, dynamic>>()
            .map(
              (e) => TopologyEdgeView(
                from: e['from'] as String? ?? '',
                to: e['to'] as String? ?? '',
                kind: e['kind'] as String? ?? 'home_relay',
                label: e['label'] as String? ?? '',
                hopIndex: (e['hop_index'] as num?)?.toInt() ?? 1,
              ),
            )
            .toList(),
      );

  ActiveCallView _parseCall(Map<String, dynamic> m) => ActiveCallView(
        callId: m['call_id'] as String? ?? '',
        conversationId: m['conversation_id'] as String? ?? '',
        peerId: m['peer_id'] as String? ?? '',
        videoEnabled: m['video_enabled'] as bool? ?? false,
        state: m['state'] as String? ?? 'active',
        sasWords: (m['sas_words'] as List<dynamic>? ?? const []).cast<String>(),
        sasWords6: (m['sas_words_6'] as List<dynamic>? ?? const []).cast<String>(),
        keyEpoch: (m['key_epoch'] as num?)?.toInt() ?? 0,
        audioCodec: m['audio_codec'] as String? ?? 'opus',
        videoCodec: m['video_codec'] as String? ?? 'av1',
        startedAtMs: (m['started_at_ms'] as num?)?.toInt() ?? 0,
        sframeFramesVerified: (m['sframe_frames_verified'] as num?)?.toInt() ?? 0,
      );

  WasmModView _parseWasmMod(Map<String, dynamic> m) => WasmModView(
        id: m['id'] as String? ?? '',
        name: m['name'] as String? ?? '',
        version: m['version'] as String? ?? '1.0.0',
        enabled: m['enabled'] as bool? ?? true,
        builtIn: m['built_in'] as bool? ?? false,
        maxMemoryMib: (m['max_memory_mib'] as num?)?.toInt() ?? 4,
        fuelPerInvocation: (m['fuel_per_invocation'] as num?)?.toInt() ?? 100000,
        slashCommands: (m['slash_commands'] as List<dynamic>? ?? const []).cast<String>(),
        customCardTypes: (m['custom_card_types'] as List<dynamic>? ?? const []).cast<String>(),
      );

  SecurityAuditEntryView _parseAudit(Map<String, dynamic> m) => SecurityAuditEntryView(
        tsMs: (m['ts_ms'] as num?)?.toInt() ?? 0,
        category: m['category'] as String? ?? 'system',
        summary: m['summary'] as String? ?? '',
      );

  SearchHitView _parseSearchHit(Map<String, dynamic> m) => SearchHitView(
        msgId: m['msg_id'] as String,
        conversationId: m['conversation_id'] as String,
        senderUid: m['sender_uid'] as String,
        sentAtMs: (m['sent_at_ms'] as num).toInt(),
        body: m['body'] as String,
      );

  DeviceSummary _parseDevice(Map<String, dynamic> m) => DeviceSummary(
        deviceId: m['device_id'] as String,
        deviceName: m['device_name'] as String,
        platform: m['platform'] as String,
        routeBadge: m['route_badge'] as String,
        isCurrent: m['is_current'] as bool,
        fingerprint: m['fingerprint'] as String,
        lastSeenLabel: m['last_seen_label'] as String,
      );

  @override
  Future<List<AccountSummary>> listKnownAccounts() async {
    final data = await _invoke({'op': 'list_known_accounts'}) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseAccount).toList();
  }

  @override
  Future<AccountSummary> loginOpaque({
    required String accountId,
    required String password,
  }) async {
    final data = await _invoke({
      'op': 'login_opaque',
      'account_id': accountId,
      'password': password,
    }) as Map<String, dynamic>;
    return _parseAccount(data);
  }

  @override
  Future<RegistrationResult> registerAccount({
    required String username,
    required String nodeHost,
    required String password,
    String? emailOtp,
    String? inviteCode,
  }) async {
    final data = await _invoke({
      'op': 'register_account',
      'username': username,
      'node_host': nodeHost,
      'password': password,
      'email_otp': ?emailOtp,
      if (inviteCode != null && inviteCode.trim().isNotEmpty) 'invite_code': inviteCode.trim(),
    }) as Map<String, dynamic>;
    return RegistrationResult(
      account: _parseAccount(data['account'] as Map<String, dynamic>),
      mnemonic24Words: (data['mnemonic24_words'] as List<dynamic>).cast<String>(),
    );
  }

  @override
  Future<AccountSummary> recoverWithMnemonic({
    required String accountId,
    required String password,
    required String mnemonic24,
  }) async {
    final data = await _invoke({
      'op': 'recover_with_mnemonic',
      'account_id': accountId,
      'password': password,
      'mnemonic24': mnemonic24,
    }) as Map<String, dynamic>;
    return _parseAccount(data);
  }

  @override
  Future<AccountSummary> pairWithQrUri(String qrUri) async {
    final data = await _invoke({'op': 'pair_with_qr_uri', 'qr_uri': qrUri}) as Map<String, dynamic>;
    return _parseAccount(data);
  }

  @override
  Future<void> logoutAccount(String accountId) async {
    await _invoke({'op': 'logout_account', 'account_id': accountId});
  }

  @override
  Future<List<AccountSummary>> listAccounts() async {
    final data = await _invoke({'op': 'list_accounts'}) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseAccount).toList();
  }

  @override
  Future<List<ConversationSummary>> listConversations(String accountId) async {
    final data = await _invoke({
      'op': 'list_conversations',
      'account_id': accountId,
    }) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseConversation).toList();
  }

  @override
  Future<ConversationSummary> createConversation({
    required String accountId,
    required String peerId,
    required String title,
    required bool isGroup,
  }) async {
    final data = await _invoke({
      'op': 'create_conversation',
      'account_id': accountId,
      'peer_id': peerId,
      'title': title,
      'is_group': isGroup,
    }) as Map<String, dynamic>;
    return _parseConversation(data);
  }

  @override
  Future<void> deleteConversation(String accountId, String conversationId) async {
    await _invoke({
      'op': 'delete_conversation',
      'account_id': accountId,
      'conversation_id': conversationId,
    });
  }

  @override
  Future<ConversationSummary> updateConversationMeta({
    required String accountId,
    required String conversationId,
    String? title,
    bool? pinned,
    String? folder,
    bool? muted,
    String? draftText,
    String? pinnedMsgId,
    int? disappearingTtlSecs,
    bool markRead = false,
  }) async {
    final data = await _invoke({
      'op': 'update_conversation_meta',
      'account_id': accountId,
      'conversation_id': conversationId,
      'title': ?title,
      'pinned': ?pinned,
      'folder': ?folder,
      'muted': ?muted,
      'draft_text': ?draftText,
      'pinned_msg_id': ?pinnedMsgId,
      'disappearing_ttl_secs': ?disappearingTtlSecs,
      'mark_read': markRead,
    }) as Map<String, dynamic>;
    return _parseConversation(data);
  }

  @override
  Future<List<MessageView>> listMessages(String accountId, String conversationId) async {
    final data = await _invoke({
      'op': 'list_messages',
      'account_id': accountId,
      'conversation_id': conversationId,
    }) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseMessage).toList();
  }

  @override
  Future<List<MessageView>> listConversationMedia(String accountId, String conversationId) async {
    final data = await _invoke({
      'op': 'list_conversation_media',
      'account_id': accountId,
      'conversation_id': conversationId,
    }) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseMessage).toList();
  }

  @override
  Future<List<SearchHitView>> searchMessages(String accountId, String query) async {
    final data = await _invoke({
      'op': 'search_messages',
      'account_id': accountId,
      'query': query,
    }) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseSearchHit).toList();
  }

  @override
  Future<MessageView> sendText(
    String accountId,
    String conversationId,
    String text, {
    String? replyToMsgId,
    String? replyToPreview,
  }) async {
    final data = await _invoke({
      'op': 'send_text',
      'account_id': accountId,
      'conversation_id': conversationId,
      'text': text,
      'reply_to_msg_id': ?replyToMsgId,
      'reply_to_preview': ?replyToPreview,
    }) as Map<String, dynamic>;
    return _parseMessage(data);
  }

  @override
  Future<MessageView> sendAttachment({
    required String accountId,
    required String conversationId,
    required String filePath,
    String caption = '',
  }) async {
    final data = await _invoke({
      'op': 'send_attachment',
      'account_id': accountId,
      'conversation_id': conversationId,
      'file_path': filePath,
      'caption': caption,
    }) as Map<String, dynamic>;
    return _parseMessage(data);
  }

  @override
  Future<int> exportAttachment({
    required String accountId,
    required String chunkRef,
    required String destPath,
  }) async {
    final data = await _invoke({
      'op': 'export_attachment',
      'account_id': accountId,
      'chunk_ref': chunkRef,
      'dest_path': destPath,
    }) as Map<String, dynamic>;
    return (data['bytes'] as num?)?.toInt() ?? 0;
  }

  @override
  Future<void> recallMessage(String accountId, String conversationId, String msgId) async {
    await _invoke({
      'op': 'recall_message',
      'account_id': accountId,
      'conversation_id': conversationId,
      'msg_id': msgId,
    });
  }

  @override
  Future<MessageView> editMessage({
    required String accountId,
    required String conversationId,
    required String msgId,
    required String newText,
  }) async {
    final data = await _invoke({
      'op': 'edit_message',
      'account_id': accountId,
      'conversation_id': conversationId,
      'msg_id': msgId,
      'new_text': newText,
    }) as Map<String, dynamic>;
    return _parseMessage(data);
  }

  @override
  Future<MessageView> forwardMessage({
    required String accountId,
    required String fromConversationId,
    required String msgId,
    required String toConversationId,
  }) async {
    final data = await _invoke({
      'op': 'forward_message',
      'account_id': accountId,
      'from_conversation_id': fromConversationId,
      'msg_id': msgId,
      'to_conversation_id': toConversationId,
    }) as Map<String, dynamic>;
    return _parseMessage(data);
  }

  @override
  Future<void> sendReadReceipt(String accountId, String conversationId, String upToMsgId) async {
    await _invoke({
      'op': 'send_read_receipt',
      'account_id': accountId,
      'conversation_id': conversationId,
      'up_to_msg_id': upToMsgId,
    });
  }

  @override
  Future<void> sendTyping(String accountId, String conversationId, {required bool isTyping}) async {
    await _invoke({
      'op': 'send_typing',
      'account_id': accountId,
      'conversation_id': conversationId,
      'is_typing': isTyping,
    });
  }

  @override
  Future<NodeHealthView> pingNode(String accountId) async {
    final data = await _invoke({
      'op': 'ping_node',
      'account_id': accountId,
    }) as Map<String, dynamic>;
    return NodeHealthView(
      nodeHost: data['node_host'] as String? ?? '',
      online: data['online'] as bool? ?? false,
      rttMs: (data['rtt_ms'] as num?)?.toInt() ?? 0,
      error: data['error'] as String?,
    );
  }

  @override
  Future<PeerFingerprintView> getPeerFingerprint(
    String accountId,
    String conversationId,
  ) async {
    final data = await _invoke({
      'op': 'get_peer_fingerprint',
      'account_id': accountId,
      'conversation_id': conversationId,
    }) as Map<String, dynamic>;
    return PeerFingerprintView(
      localAccountId: data['local_account_id'] as String? ?? accountId,
      peerId: data['peer_id'] as String? ?? '',
      safetyNumber: data['safety_number'] as String? ?? '',
      sasCode: data['sas_code'] as String? ?? '',
      peerVerifiedOnline: data['peer_verified_online'] as bool? ?? false,
    );
  }

  @override
  Future<int> syncMessages(String accountId) async {
    final data = await _invoke({
      'op': 'sync_messages',
      'account_id': accountId,
    }) as Map<String, dynamic>;
    return (data['new_messages'] as num?)?.toInt() ?? 0;
  }

  @override
  Future<int> waitSyncMessages(String accountId, {int timeoutMs = 1200}) async {
    final data = await _invoke(
      {
        'op': 'wait_sync_messages',
        'account_id': accountId,
        'timeout_ms': timeoutMs,
      },
      useSyncLane: true,
    ) as Map<String, dynamic>;
    return (data['new_messages'] as num?)?.toInt() ?? 0;
  }

  @override
  Future<GroupInfoView> getGroupInfo(String accountId, String conversationId) async {
    final data = await _invoke({
      'op': 'get_group_info',
      'account_id': accountId,
      'conversation_id': conversationId,
    }) as Map<String, dynamic>;
    return _parseGroupInfo(data);
  }

  @override
  Future<GroupInfoView> groupAddMember(
    String accountId,
    String conversationId,
    String memberId,
  ) async {
    final data = await _invoke({
      'op': 'group_add_member',
      'account_id': accountId,
      'conversation_id': conversationId,
      'member_id': memberId,
    }) as Map<String, dynamic>;
    return _parseGroupInfo(data);
  }

  @override
  Future<GroupInfoView> groupRemoveMember(
    String accountId,
    String conversationId,
    String memberId,
  ) async {
    final data = await _invoke({
      'op': 'group_remove_member',
      'account_id': accountId,
      'conversation_id': conversationId,
      'member_id': memberId,
    }) as Map<String, dynamic>;
    return _parseGroupInfo(data);
  }

  @override
  Future<GroupInfoView> groupUpdateAnnouncement(
    String accountId,
    String conversationId,
    String announcement,
  ) async {
    final data = await _invoke({
      'op': 'group_update_announcement',
      'account_id': accountId,
      'conversation_id': conversationId,
      'announcement': announcement,
    }) as Map<String, dynamic>;
    return _parseGroupInfo(data);
  }

  @override
  Future<ActiveCallView> startCall(
    String accountId,
    String conversationId, {
    bool videoEnabled = false,
  }) async {
    final data = await _invoke({
      'op': 'start_call',
      'account_id': accountId,
      'conversation_id': conversationId,
      'video_enabled': videoEnabled,
    }) as Map<String, dynamic>;
    return _parseCall(data);
  }

  @override
  Future<ActiveCallView> answerCall(String accountId, String callId) async {
    final data = await _invoke({
      'op': 'answer_call',
      'account_id': accountId,
      'call_id': callId,
    }) as Map<String, dynamic>;
    return _parseCall(data);
  }

  @override
  Future<void> endCall(String accountId, String callId) async {
    await _invoke({
      'op': 'end_call',
      'account_id': accountId,
      'call_id': callId,
    });
  }

  @override
  Future<List<ActiveCallView>> getActiveCalls(String accountId) async {
    final data = await _invoke({
      'op': 'get_active_calls',
      'account_id': accountId,
    }) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseCall).toList();
  }

  @override
  Future<List<WasmModView>> listWasmMods(String accountId) async {
    final data = await _invoke({
      'op': 'list_wasm_mods',
      'account_id': accountId,
    }) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseWasmMod).toList();
  }

  @override
  Future<WasmModView> installWasmMod(String accountId, String manifestJson) async {
    final data = await _invoke({
      'op': 'install_wasm_mod',
      'account_id': accountId,
      'manifest_json': manifestJson,
    }) as Map<String, dynamic>;
    return _parseWasmMod(data);
  }

  @override
  Future<WasmModView> toggleWasmMod(
    String accountId,
    String modId, {
    required bool enabled,
  }) async {
    final data = await _invoke({
      'op': 'toggle_wasm_mod',
      'account_id': accountId,
      'mod_id': modId,
      'enabled': enabled,
    }) as Map<String, dynamic>;
    return _parseWasmMod(data);
  }

  @override
  Future<void> removeWasmMod(String accountId, String modId) async {
    await _invoke({
      'op': 'remove_wasm_mod',
      'account_id': accountId,
      'mod_id': modId,
    });
  }

  @override
  Future<MessageView> sendWasmSlashCommand({
    required String accountId,
    required String conversationId,
    required String modId,
    required String cmd,
    required String args,
  }) async {
    final data = await _invoke({
      'op': 'send_wasm_slash_command',
      'account_id': accountId,
      'conversation_id': conversationId,
      'mod_id': modId,
      'cmd': cmd,
      'args': args,
    }) as Map<String, dynamic>;
    return _parseMessage(data);
  }

  @override
  Future<int> exportEncryptedBackup({
    required String accountId,
    required String destPath,
    required String passphrase,
  }) async {
    final data = await _invoke({
      'op': 'export_encrypted_backup',
      'account_id': accountId,
      'dest_path': destPath,
      'passphrase': passphrase,
    }) as Map<String, dynamic>;
    return (data['messages_exported'] as num?)?.toInt() ?? 0;
  }

  @override
  Future<int> importEncryptedBackup({
    required String accountId,
    required String srcPath,
    required String passphrase,
  }) async {
    final data = await _invoke({
      'op': 'import_encrypted_backup',
      'account_id': accountId,
      'src_path': srcPath,
      'passphrase': passphrase,
    }) as Map<String, dynamic>;
    return (data['messages_imported'] as num?)?.toInt() ?? 0;
  }

  @override
  Future<List<SecurityAuditEntryView>> listSecurityAudit(String accountId) async {
    final data = await _invoke({
      'op': 'list_security_audit',
      'account_id': accountId,
    }) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseAudit).toList();
  }

  @override
  Future<void> updateConversationPolicy(
    String accountId,
    String conversationId,
    MultiSelectPolicyView policy, {
    required bool dualSignedApproved,
  }) async {
    await _invoke({
      'op': 'update_conversation_policy',
      'account_id': accountId,
      'conversation_id': conversationId,
      'policy': {
        'kem_algs': policy.kemAlgs,
        'sig_algs': policy.sigAlgs,
        'aead_algs': policy.aeadAlgs,
        'kdf_algs': policy.kdfAlgs,
      },
      'dual_signed_approved': dualSignedApproved,
    });
  }

  @override
  Future<RouteStatusView> getRouteStatus() async {
    final data = await _invoke({'op': 'get_route_status'}) as Map<String, dynamic>;
    return _parseRouteStatus(data);
  }

  @override
  Future<TopologyGraphView> getTopologyGraph(String accountId) async {
    final data = await _invoke({
      'op': 'get_topology_graph',
      'account_id': accountId,
    }) as Map<String, dynamic>;
    return _parseTopologyGraph(data);
  }

  @override
  Future<GroupInfoView> groupSetRelay(
    String accountId,
    String conversationId, {
    required bool enabled,
  }) async {
    final data = await _invoke({
      'op': 'group_set_relay',
      'account_id': accountId,
      'conversation_id': conversationId,
      'enabled': enabled,
    }) as Map<String, dynamic>;
    return _parseGroupInfo(data);
  }

  @override
  Future<void> setTopologyPolicy(TopologyPolicyMode mode, {int maxHops = 4}) async {
    final data = await _invoke({
      'op': 'set_topology_policy',
      'mode': mode.name,
      'max_hops': maxHops,
    }) as Map<String, dynamic>;
    _routeStream.add(_parseRouteStatus(data));
  }

  @override
  Future<void> setPowerPolicy(PowerMeshPolicyTier tier) async {
    await _invoke({'op': 'set_power_policy', 'tier': tier.name});
  }

  @override
  Future<List<DeviceSummary>> listDevices(String accountId) async {
    final data = await _invoke({'op': 'list_devices', 'account_id': accountId}) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map(_parseDevice).toList();
  }

  @override
  Future<void> revokeDevice(String accountId, String deviceId) async {
    await _invoke({'op': 'revoke_device', 'account_id': accountId, 'device_id': deviceId});
  }

  @override
  Future<String> createQrPairingOffer(String accountId) async {
    final data = await _invoke({'op': 'create_qr_pairing_offer', 'account_id': accountId})
        as Map<String, dynamic>;
    return data['uri'] as String;
  }

  @override
  Future<Uint8List> readDecryptedChunk(String accountId, String chunkRef) async {
    final sendPort = await _ensureWorker();
    final replyPort = ReceivePort();
    try {
      sendPort.send(<Object?>['read_chunk', replyPort.sendPort, accountId, chunkRef]);
      final response = await replyPort.first as List<Object?>;
      final ok = response[0]! as bool;
      if (!ok) {
        throw StateError((response[1] as String?) ?? 'readDecryptedChunk worker error');
      }
      return response[1]! as Uint8List;
    } finally {
      replyPort.close();
    }
  }

  @override
  Future<void> validateThemeJson(String rawJson) async {
    await _invoke({'op': 'validate_theme_json', 'raw_json': rawJson});
  }

  @override
  Future<String> invokeWasmModAction(
    String modId,
    String actionId, {
    String? accountId,
    String? conversationId,
    String? targetMsgId,
  }) async {
    final data = await _invoke({
      'op': 'invoke_wasm_mod_action',
      'mod_id': modId,
      'action_id': actionId,
      'account_id': ?accountId,
      'conversation_id': ?conversationId,
      'target_msg_id': ?targetMsgId,
    });
    if (data is Map<String, dynamic> && data['message'] is String) {
      return data['message'] as String;
    }
    return jsonEncode(data);
  }

  @override
  Future<ActiveCallView> rotateCallKeyEpoch(String accountId, String callId) async {
    final data = await _invoke({
      'op': 'rotate_call_key_epoch',
      'account_id': accountId,
      'call_id': callId,
    }) as Map<String, dynamic>;
    return _parseCall(data);
  }

  @override
  Future<MediaStreamGrantView> issueMediaStreamGrant(String accountId, String chunkRef) async {
    final data = await _invoke({
      'op': 'issue_media_stream_grant',
      'account_id': accountId,
      'chunk_ref': chunkRef,
    }) as Map<String, dynamic>;
    return MediaStreamGrantView(
      url: data['url'] as String? ?? '',
      tokenId: data['token_id'] as String? ?? '',
    );
  }

  @override
  Future<bool> revokeMediaStreamGrant(String tokenId) async {
    final data = await _invoke({
      'op': 'revoke_media_stream_grant',
      'token_id': tokenId,
    }) as Map<String, dynamic>;
    return data['revoked'] as bool? ?? false;
  }

  @override
  Future<QrPairingApprovalView> approveQrPairing(
    String accountId,
    String qrUri, {
    String? newDeviceLabel,
  }) async {
    final data = await _invoke({
      'op': 'approve_qr_pairing',
      'account_id': accountId,
      'qr_uri': qrUri,
      'new_device_label': ?newDeviceLabel,
    }) as Map<String, dynamic>;
    return QrPairingApprovalView(
      pairId: data['pair_id'] as String? ?? '',
      newDeviceId: data['new_device_id'] as String? ?? '',
      sasWords6: (data['sas_words_6'] as List<dynamic>? ?? const []).cast<String>(),
    );
  }

  @override
  Future<void> sendStrangerRequest(String accountId, String recipientUid, String introText) async {
    await _invoke({
      'op': 'send_stranger_request',
      'account_id': accountId,
      'recipient_uid': recipientUid,
      'intro_text': introText,
    });
  }

  @override
  Future<List<StrangerRequestView>> listStrangerRequests(String accountId) async {
    final data = await _invoke({
      'op': 'list_stranger_requests',
      'account_id': accountId,
    }) as List<dynamic>;
    return data.cast<Map<String, dynamic>>().map((m) {
      final rawIntro = (m['encrypted_intro'] as List<dynamic>? ?? const []).cast<int>();
      final preview = utf8.decode(rawIntro, allowMalformed: true);
      return StrangerRequestView(
        requestId: m['request_id'] as String? ?? '',
        recipientUid: m['recipient_uid'] as String? ?? '',
        senderUid: m['sender_uid'] as String? ?? '',
        introPreview: preview,
        createdAtMs: (m['created_at'] as num?)?.toInt() ?? 0,
      );
    }).toList();
  }

  @override
  Future<void> decideStrangerRequest(
    String accountId,
    String requestId, {
    required bool accept,
  }) async {
    await _invoke({
      'op': 'decide_stranger_request',
      'account_id': accountId,
      'request_id': requestId,
      'accept': accept,
    });
  }

  @override
  Future<NodeDescriptorView> fetchNodeDescriptor(String nodeHost) async {
    final data = await _invoke({
      'op': 'fetch_node_descriptor',
      'node_host': nodeHost,
    }) as Map<String, dynamic>;
    return NodeDescriptorView(
      nodeHost: data['node_host'] as String? ?? nodeHost,
      protocolVersion: data['protocol_version'] as String? ?? '2.2',
      federationEnabled: data['federation_enabled'] as bool? ?? false,
      requireInviteCode: data['require_invite_code'] as bool? ?? false,
      registrationPowBits: (data['registration_pow_bits'] as num?)?.toInt(),
    );
  }

  @override
  Stream<RouteStatusView> watchRouteStatus() => _routeStream.stream;

  void dispose() {
    _disposed = true;
    final fut = _workerPortFuture;
    if (fut != null) {
      unawaited(
        fut.then((port) => port.send(null)).catchError((_) {}),
      );
    }
    final syncFut = _syncWorkerPortFuture;
    if (syncFut != null) {
      unawaited(
        syncFut.then((port) => port.send(null)).catchError((_) {}),
      );
    }
    _workerIsolate?.kill(priority: Isolate.beforeNextEvent);
    _workerIsolate = null;
    _syncWorkerIsolate?.kill(priority: Isolate.beforeNextEvent);
    _syncWorkerIsolate = null;
    unawaited(_routeStream.close());
  }
}
