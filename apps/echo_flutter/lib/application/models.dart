import 'package:flutter/foundation.dart';

/// Security coverage tier computed from a four-dimensional multi-select policy.
enum SecurityTierView {
  classicalOnly,
  standardPqcHybrid,
  multiHeterogeneousPqc,
}

/// Active transport path badge displayed in the chat header (PLAN §3.6 / CPHelp §5.7).
enum LinkBadgeKind {
  direct,
  mesh,
  tree,
  hybrid,
  homeRelay,
  offlineMailbox,
}

/// User-selectable adaptive overlay topology strategy (CPHelp §5.7).
enum TopologyPolicyMode {
  auto,
  preferDirect,
  meshMultiHop,
  tree,
  hybrid,
}

/// Four-tier mobile/desktop power & mesh collaboration policy (PLAN §7.3.4).
enum PowerMeshPolicyTier {
  eco,
  smart,
  alwaysOnDirect,
  fullMeshNode,
}

/// Shortcut checkbox templates for the four-dimensional crypto quiz.
enum CryptoTemplateKind {
  compact,
  balanced,
  fortress,
  heterogeneous,
}

/// Catalog entry for a selectable cryptographic algorithm.
@immutable
class CryptoAlgOption {
  const CryptoAlgOption({
    required this.id,
    required this.name,
    required this.family,
    required this.isPqc,
    required this.handshakeBytes,
    required this.implementedInBuild,
  });

  final int id;
  final String name;
  final String family;
  final bool isPqc;
  final int handshakeBytes;
  final bool implementedInBuild;
}

/// Canonical v2.1 algorithm IDs matching `crates/echo-proto/src/models.rs`.
abstract final class EchoAlgCatalog {
  static const int kemX25519 = 0x0101;
  static const int kemX448 = 0x0102;
  static const int kemMlKem512 = 0x0201;
  static const int kemMlKem768 = 0x0202;
  static const int kemMlKem1024 = 0x0203;
  static const int kemHqc192 = 0x0301;
  static const int kemFrodo976 = 0x0401;
  static const int kemMcEliece = 0x0501;

  static const int sigEd25519 = 0x1101;
  static const int sigEd448 = 0x1102;
  static const int sigMlDsa44 = 0x1201;
  static const int sigMlDsa65 = 0x1202;
  static const int sigMlDsa87 = 0x1203;
  static const int sigSlhDsa192f = 0x1302;

  static const int aeadXChaCha20 = 0x2101;
  static const int aeadAes256Gcm = 0x2102;
  static const int aeadChaCha20 = 0x2103;
  static const int aeadAegis256 = 0x2104;
  static const int aeadAes256GcmSiv = 0x2105;

  static const int kdfHkdfBlake3 = 0x3101;
  static const int kdfHkdfSha3_512 = 0x3102;
  static const int kdfShake256 = 0x3103;

  static const List<CryptoAlgOption> kems = [
    CryptoAlgOption(
      id: kemX25519,
      name: 'X25519',
      family: '椭圆曲线 (经典)',
      isPqc: false,
      handshakeBytes: 64,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: kemMlKem512,
      name: 'ML-KEM-512',
      family: 'NIST 格密码 Level 1',
      isPqc: true,
      handshakeBytes: 1568,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: kemMlKem768,
      name: 'ML-KEM-768',
      family: 'NIST 格密码 Level 3',
      isPqc: true,
      handshakeBytes: 2272,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: kemMlKem1024,
      name: 'ML-KEM-1024',
      family: 'NIST 格密码 Level 5',
      isPqc: true,
      handshakeBytes: 3136,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: kemHqc192,
      name: 'HQC-192',
      family: '编码密码 (可选特性)',
      isPqc: true,
      handshakeBytes: 13548,
      implementedInBuild: false,
    ),
    CryptoAlgOption(
      id: kemFrodo976,
      name: 'FrodoKEM-976',
      family: '无环格 (可选特性)',
      isPqc: true,
      handshakeBytes: 31376,
      implementedInBuild: false,
    ),
    CryptoAlgOption(
      id: kemMcEliece,
      name: 'Classic-McEliece',
      family: '古典编码 (按需在线)',
      isPqc: true,
      handshakeBytes: 261216,
      implementedInBuild: false,
    ),
  ];

  static const List<CryptoAlgOption> sigs = [
    CryptoAlgOption(
      id: sigEd25519,
      name: 'Ed25519',
      family: '经典椭圆曲线签名',
      isPqc: false,
      handshakeBytes: 96,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: sigMlDsa44,
      name: 'ML-DSA-44',
      family: 'NIST 格签名 Level 2',
      isPqc: true,
      handshakeBytes: 3732,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: sigMlDsa65,
      name: 'ML-DSA-65',
      family: 'NIST 格签名 Level 3',
      isPqc: true,
      handshakeBytes: 5261,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: sigMlDsa87,
      name: 'ML-DSA-87',
      family: 'NIST 格签名 Level 5',
      isPqc: true,
      handshakeBytes: 7219,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: sigSlhDsa192f,
      name: 'SLH-DSA-SHAKE-192f',
      family: '无状态哈希签名 (可选)',
      isPqc: true,
      handshakeBytes: 35712,
      implementedInBuild: false,
    ),
  ];

  static const List<CryptoAlgOption> aeads = [
    CryptoAlgOption(
      id: aeadXChaCha20,
      name: 'XChaCha20-Poly1305',
      family: '流密码 (192-bit Nonce)',
      isPqc: true,
      handshakeBytes: 0,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: aeadAes256Gcm,
      name: 'AES-256-GCM',
      family: '分组密码 (硬件加速)',
      isPqc: true,
      handshakeBytes: 0,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: aeadChaCha20,
      name: 'ChaCha20-Poly1305',
      family: '轻量流密码',
      isPqc: true,
      handshakeBytes: 0,
      implementedInBuild: true,
    ),
  ];

  static const List<CryptoAlgOption> kdfs = [
    CryptoAlgOption(
      id: kdfHkdfBlake3,
      name: 'HKDF-BLAKE3',
      family: '极速并行哈希',
      isPqc: true,
      handshakeBytes: 0,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: kdfHkdfSha3_512,
      name: 'HKDF-SHA3-512',
      family: 'Keccak 海绵结构',
      isPqc: true,
      handshakeBytes: 0,
      implementedInBuild: true,
    ),
    CryptoAlgOption(
      id: kdfShake256,
      name: 'SHAKE256',
      family: 'XOF 可扩展输出',
      isPqc: true,
      handshakeBytes: 0,
      implementedInBuild: true,
    ),
  ];
}

/// Immutable four-dimensional multi-select crypto policy (1..=4 items per dimension).
@immutable
class MultiSelectPolicyView {
  const MultiSelectPolicyView({
    required this.kemAlgs,
    required this.sigAlgs,
    required this.aeadAlgs,
    required this.kdfAlgs,
  });

  factory MultiSelectPolicyView.fromTemplate(CryptoTemplateKind template) {
    switch (template) {
      case CryptoTemplateKind.compact:
        return const MultiSelectPolicyView(
          kemAlgs: [EchoAlgCatalog.kemX25519, EchoAlgCatalog.kemMlKem512],
          sigAlgs: [EchoAlgCatalog.sigEd25519, EchoAlgCatalog.sigMlDsa44],
          aeadAlgs: [EchoAlgCatalog.aeadChaCha20],
          kdfAlgs: [EchoAlgCatalog.kdfHkdfBlake3],
        );
      case CryptoTemplateKind.balanced:
        return const MultiSelectPolicyView(
          kemAlgs: [EchoAlgCatalog.kemX25519, EchoAlgCatalog.kemMlKem768],
          sigAlgs: [EchoAlgCatalog.sigEd25519, EchoAlgCatalog.sigMlDsa65],
          aeadAlgs: [EchoAlgCatalog.aeadXChaCha20],
          kdfAlgs: [EchoAlgCatalog.kdfHkdfBlake3],
        );
      case CryptoTemplateKind.fortress:
        return const MultiSelectPolicyView(
          kemAlgs: [EchoAlgCatalog.kemX25519, EchoAlgCatalog.kemMlKem1024],
          sigAlgs: [EchoAlgCatalog.sigEd25519, EchoAlgCatalog.sigMlDsa87],
          aeadAlgs: [EchoAlgCatalog.aeadXChaCha20, EchoAlgCatalog.aeadAes256Gcm],
          kdfAlgs: [EchoAlgCatalog.kdfHkdfBlake3, EchoAlgCatalog.kdfHkdfSha3_512],
        );
      case CryptoTemplateKind.heterogeneous:
        return const MultiSelectPolicyView(
          kemAlgs: [
            EchoAlgCatalog.kemX25519,
            EchoAlgCatalog.kemMlKem768,
            EchoAlgCatalog.kemMlKem1024,
          ],
          sigAlgs: [
            EchoAlgCatalog.sigEd25519,
            EchoAlgCatalog.sigMlDsa65,
            EchoAlgCatalog.sigMlDsa87,
          ],
          aeadAlgs: [
            EchoAlgCatalog.aeadXChaCha20,
            EchoAlgCatalog.aeadAes256Gcm,
            EchoAlgCatalog.aeadChaCha20,
          ],
          kdfAlgs: [
            EchoAlgCatalog.kdfHkdfBlake3,
            EchoAlgCatalog.kdfHkdfSha3_512,
            EchoAlgCatalog.kdfShake256,
          ],
        );
    }
  }

  final List<int> kemAlgs;
  final List<int> sigAlgs;
  final List<int> aeadAlgs;
  final List<int> kdfAlgs;

  bool get isValid =>
      kemAlgs.isNotEmpty &&
      kemAlgs.length <= 4 &&
      sigAlgs.isNotEmpty &&
      sigAlgs.length <= 4 &&
      aeadAlgs.isNotEmpty &&
      aeadAlgs.length <= 4 &&
      kdfAlgs.isNotEmpty &&
      kdfAlgs.length <= 4;

  bool get hasPqcKem => kemAlgs.any((id) => id != EchoAlgCatalog.kemX25519 && id != EchoAlgCatalog.kemX448);

  bool get hasPqcSig => sigAlgs.any((id) => id != EchoAlgCatalog.sigEd25519 && id != EchoAlgCatalog.sigEd448);

  SecurityTierView get securityTier {
    if (!hasPqcKem || !hasPqcSig) return SecurityTierView.classicalOnly;
    final pqcKemCount = kemAlgs.where((id) => id != EchoAlgCatalog.kemX25519 && id != EchoAlgCatalog.kemX448).length;
    final pqcSigCount = sigAlgs.where((id) => id != EchoAlgCatalog.sigEd25519 && id != EchoAlgCatalog.sigEd448).length;
    final hasLevel5 = kemAlgs.contains(EchoAlgCatalog.kemMlKem1024) &&
        sigAlgs.contains(EchoAlgCatalog.sigMlDsa87);
    if (pqcKemCount >= 2 || pqcSigCount >= 2 || (hasLevel5 && aeadAlgs.length >= 2)) {
      return SecurityTierView.multiHeterogeneousPqc;
    }
    return SecurityTierView.standardPqcHybrid;
  }

  bool isDowngradeTo(MultiSelectPolicyView next) {
    if (next.securityTier.index < securityTier.index) return true;
    if (kemAlgs.any((id) => !next.kemAlgs.contains(id))) return true;
    if (sigAlgs.any((id) => !next.sigAlgs.contains(id))) return true;
    if (aeadAlgs.any((id) => !next.aeadAlgs.contains(id))) return true;
    if (kdfAlgs.any((id) => !next.kdfAlgs.contains(id))) return true;
    return false;
  }

  PolicyCostView estimateCost() {
    var handshakeBytes = 0;
    for (final id in kemAlgs) {
      final opt = EchoAlgCatalog.kems.where((e) => e.id == id);
      if (opt.isNotEmpty) handshakeBytes += opt.first.handshakeBytes;
    }
    for (final id in sigAlgs) {
      final opt = EchoAlgCatalog.sigs.where((e) => e.id == id);
      if (opt.isNotEmpty) handshakeBytes += opt.first.handshakeBytes;
    }
    final msgOverhead = aeadAlgs.length * 16;
    final estMs = 0.08 * aeadAlgs.length + 0.04 * kdfAlgs.length;
    final tier = securityTier;
    final tierTag = switch (tier) {
      SecurityTierView.classicalOnly => '仅经典',
      SecurityTierView.standardPqcHybrid => '标准抗量子',
      SecurityTierView.multiHeterogeneousPqc => '多重异构抗量子',
    };
    return PolicyCostView(
      handshakeBytes: handshakeBytes,
      messageOverheadBytes: msgOverhead,
      estimatedMsgMs: estMs,
      securityTier: tier,
      badgeSummary: '$tierTag · ${kemAlgs.length}-KEM · ${sigAlgs.length}-SIG · ${aeadAlgs.length}-AEAD',
    );
  }

  MultiSelectPolicyView copyWith({
    List<int>? kemAlgs,
    List<int>? sigAlgs,
    List<int>? aeadAlgs,
    List<int>? kdfAlgs,
  }) {
    return MultiSelectPolicyView(
      kemAlgs: kemAlgs ?? this.kemAlgs,
      sigAlgs: sigAlgs ?? this.sigAlgs,
      aeadAlgs: aeadAlgs ?? this.aeadAlgs,
      kdfAlgs: kdfAlgs ?? this.kdfAlgs,
    );
  }
}

/// Real-time overhead and security estimate shown in the crypto quiz dashboard.
@immutable
class PolicyCostView {
  const PolicyCostView({
    required this.handshakeBytes,
    required this.messageOverheadBytes,
    required this.estimatedMsgMs,
    required this.securityTier,
    required this.badgeSummary,
  });

  final int handshakeBytes;
  final int messageOverheadBytes;
  final double estimatedMsgMs;
  final SecurityTierView securityTier;
  final String badgeSummary;
}

/// Live adaptive overlay routing status snapshot.
@immutable
class RouteStatusView {
  const RouteStatusView({
    required this.badgeKind,
    required this.hopCount,
    required this.rttMs,
    required this.pathHops,
    required this.natType,
    required this.ipv6Available,
    required this.clusterId,
    required this.isClusterGateway,
    required this.treeRole,
    required this.forwardedBytes,
  });

  final LinkBadgeKind badgeKind;
  final int hopCount;
  final int rttMs;
  final List<String> pathHops;
  final String natType;
  final bool ipv6Available;
  final String clusterId;
  final bool isClusterGateway;
  final String treeRole;
  final int forwardedBytes;

  String get badgeLabel => switch (badgeKind) {
        LinkBadgeKind.direct => '直连',
        LinkBadgeKind.mesh => '多跳 ×$hopCount',
        LinkBadgeKind.tree => '树状',
        LinkBadgeKind.hybrid => '网树混合',
        LinkBadgeKind.homeRelay => '节点中继',
        LinkBadgeKind.offlineMailbox => '离线信箱',
      };
}

/// Read-only account summary (Dart layer NEVER holds secrets or session tokens).
@immutable
class AccountSummary {
  const AccountSummary({
    required this.accountId,
    required this.displayName,
    required this.deviceId,
    required this.nodeHost,
  });

  final String accountId;
  final String displayName;
  final String deviceId;
  final String nodeHost;
}

/// One-time registration result showing the 24-word BIP-39 recovery mnemonic for user backup.
@immutable
class RegistrationResult {
  const RegistrationResult({
    required this.account,
    required this.mnemonic24Words,
  });

  final AccountSummary account;
  final List<String> mnemonic24Words;
}

/// Read-only conversation summary for sidebar list.
@immutable
class ConversationSummary {
  const ConversationSummary({
    required this.id,
    this.peerId = '',
    required this.title,
    required this.folder,
    required this.isGroup,
    required this.lastPreview,
    this.lastMessageAtMs = 0,
    required this.unreadCount,
    required this.pinned,
    this.muted = false,
    this.draftText = '',
    this.pinnedMsgId,
    this.disappearingTtlSecs = 0,
    this.peerTyping = false,
    this.groupEpoch = 0,
    this.groupMemberCount = 0,
    this.groupAnnouncement = '',
    required this.routeStatus,
    required this.cryptoPolicy,
  });

  final String id;
  final String peerId;
  final String title;
  final String folder;
  final bool isGroup;
  final String lastPreview;
  final int lastMessageAtMs;
  final int unreadCount;
  final bool pinned;
  final bool muted;
  final String draftText;
  final String? pinnedMsgId;
  final int disappearingTtlSecs;
  final bool peerTyping;
  final int groupEpoch;
  final int groupMemberCount;
  final String groupAnnouncement;
  final RouteStatusView routeStatus;
  final MultiSelectPolicyView cryptoPolicy;

  ConversationSummary copyWith({
    String? title,
    String? folder,
    String? lastPreview,
    int? lastMessageAtMs,
    int? unreadCount,
    bool? pinned,
    bool? muted,
    String? draftText,
    String? pinnedMsgId,
    int? disappearingTtlSecs,
    bool? peerTyping,
    int? groupEpoch,
    int? groupMemberCount,
    String? groupAnnouncement,
    RouteStatusView? routeStatus,
    MultiSelectPolicyView? cryptoPolicy,
  }) {
    return ConversationSummary(
      id: id,
      peerId: peerId,
      title: title ?? this.title,
      folder: folder ?? this.folder,
      isGroup: isGroup,
      lastPreview: lastPreview ?? this.lastPreview,
      lastMessageAtMs: lastMessageAtMs ?? this.lastMessageAtMs,
      unreadCount: unreadCount ?? this.unreadCount,
      pinned: pinned ?? this.pinned,
      muted: muted ?? this.muted,
      draftText: draftText ?? this.draftText,
      pinnedMsgId: pinnedMsgId ?? this.pinnedMsgId,
      disappearingTtlSecs: disappearingTtlSecs ?? this.disappearingTtlSecs,
      peerTyping: peerTyping ?? this.peerTyping,
      groupEpoch: groupEpoch ?? this.groupEpoch,
      groupMemberCount: groupMemberCount ?? this.groupMemberCount,
      groupAnnouncement: groupAnnouncement ?? this.groupAnnouncement,
      routeStatus: routeStatus ?? this.routeStatus,
      cryptoPolicy: cryptoPolicy ?? this.cryptoPolicy,
    );
  }
}

/// Read-only decrypted message snapshot for the currently visible chat viewport.
@immutable
class MessageView {
  const MessageView({
    required this.msgId,
    required this.conversationId,
    required this.senderUid,
    required this.senderName,
    required this.isOutgoing,
    required this.body,
    required this.sentAtMs,
    required this.delivered,
    this.isSystemAlert = false,
    this.expiresAtMs,
    this.attachmentRef,
    this.attachmentName,
    this.attachmentMime,
    this.attachmentSize,
    this.replyToMsgId,
    this.replyToPreview,
    this.editedAtMs,
    this.deliveredAtMs,
    this.readAtMs,
    this.wasmCardJson,
    this.wasmModId,
    this.forwardedFrom,
    this.relayPath = const [],
  });

  final String msgId;
  final String conversationId;
  final String senderUid;
  final String senderName;
  final bool isOutgoing;
  final String body;
  final int sentAtMs;
  final bool delivered;
  final bool isSystemAlert;
  final int? expiresAtMs;
  final String? attachmentRef;
  final String? attachmentName;
  final String? attachmentMime;
  final int? attachmentSize;
  final String? replyToMsgId;
  final String? replyToPreview;
  final int? editedAtMs;
  final int? deliveredAtMs;
  final int? readAtMs;
  final String? wasmCardJson;
  final String? wasmModId;
  final String? forwardedFrom;
  final List<String> relayPath;

  bool get isImageAttachment =>
      attachmentRef != null &&
      (attachmentMime ?? '').toLowerCase().startsWith('image/');
}

/// PQ-MLS group roster, epoch, announcement, and multi-hop relay setting snapshot.
@immutable
class GroupInfoView {
  const GroupInfoView({
    required this.conversationId,
    required this.title,
    required this.epoch,
    required this.members,
    required this.announcement,
    this.relayEnabled = true,
  });

  final String conversationId;
  final String title;
  final int epoch;
  final List<String> members;
  final String announcement;
  final bool relayEnabled;
}

/// Single vertex in the live vector topology graph.
@immutable
class TopologyNodeView {
  const TopologyNodeView({
    required this.id,
    required this.label,
    required this.subtitle,
    required this.kind,
    required this.online,
    this.rttMs,
  });

  final String id;
  final String label;
  final String subtitle;
  final String kind; // self | home_node | remote_node | peer | group
  final bool online;
  final int? rttMs;
}

/// Directed edge in the live vector topology graph.
@immutable
class TopologyEdgeView {
  const TopologyEdgeView({
    required this.from,
    required this.to,
    required this.kind,
    required this.label,
    required this.hopIndex,
  });

  final String from;
  final String to;
  final String kind; // home_relay | federation | direct | group_hop | group_member
  final String label;
  final int hopIndex;
}

/// Live vector topology graph showing exact connection paths to every contact and group.
@immutable
class TopologyGraphView {
  const TopologyGraphView({
    required this.accountId,
    required this.homeNodeHost,
    required this.topologyMode,
    required this.powerPolicy,
    required this.maxHops,
    required this.forwardedBytes,
    required this.nodes,
    required this.edges,
  });

  final String accountId;
  final String homeNodeHost;
  final String topologyMode;
  final String powerPolicy;
  final int maxHops;
  final int forwardedBytes;
  final List<TopologyNodeView> nodes;
  final List<TopologyEdgeView> edges;
}

/// Active or ringing SFrame E2EE call session (`echo-av`).
@immutable
class ActiveCallView {
  const ActiveCallView({
    required this.callId,
    required this.conversationId,
    required this.peerId,
    required this.videoEnabled,
    required this.state,
    required this.sasWords,
    this.sasWords6 = const [],
    this.keyEpoch = 0,
    required this.audioCodec,
    required this.videoCodec,
    required this.startedAtMs,
    required this.sframeFramesVerified,
  });

  final String callId;
  final String conversationId;
  final String peerId;
  final bool videoEnabled;
  final String state;
  final List<String> sasWords;
  final List<String> sasWords6;
  final int keyEpoch;
  final String audioCodec;
  final String videoCodec;
  final int startedAtMs;
  final int sframeFramesVerified;
}

/// Loopback HTTP Range media stream grant (`WP-19`).
@immutable
class MediaStreamGrantView {
  const MediaStreamGrantView({required this.url, required this.tokenId});

  final String url;
  final String tokenId;
}

/// Result of approving a new device's QR pairing offer on an existing device (`WP-18`).
@immutable
class QrPairingApprovalView {
  const QrPairingApprovalView({
    required this.pairId,
    required this.newDeviceId,
    required this.sasWords6,
  });

  final String pairId;
  final String newDeviceId;
  final List<String> sasWords6;
}

/// Pending stranger contact request from `StrangerRequestBox` (`WP-15`).
@immutable
class StrangerRequestView {
  const StrangerRequestView({
    required this.requestId,
    required this.recipientUid,
    required this.senderUid,
    required this.introPreview,
    required this.createdAtMs,
  });

  final String requestId;
  final String recipientUid;
  final String senderUid;
  final String introPreview;
  final int createdAtMs;
}

/// Public `.well-known/echo-node` discovery descriptor (`WP-17`).
@immutable
class NodeDescriptorView {
  const NodeDescriptorView({
    required this.nodeHost,
    required this.protocolVersion,
    required this.federationEnabled,
    required this.requireInviteCode,
    this.registrationPowBits,
  });

  final String nodeHost;
  final String protocolVersion;
  final bool federationEnabled;
  final bool requireInviteCode;
  final int? registrationPowBits;
}

/// Installed WASM mod sandbox descriptor (`echo-wasm-host`).
@immutable
class WasmModView {
  const WasmModView({
    required this.id,
    required this.name,
    required this.version,
    required this.enabled,
    required this.builtIn,
    required this.maxMemoryMib,
    required this.fuelPerInvocation,
    required this.slashCommands,
    required this.customCardTypes,
  });

  final String id;
  final String name;
  final String version;
  final bool enabled;
  final bool builtIn;
  final int maxMemoryMib;
  final int fuelPerInvocation;
  final List<String> slashCommands;
  final List<String> customCardTypes;
}

/// Encrypted local security audit log entry.
@immutable
class SecurityAuditEntryView {
  const SecurityAuditEntryView({
    required this.tsMs,
    required this.category,
    required this.summary,
  });

  final int tsMs;
  final String category;
  final String summary;
}

/// Local encrypted FTS5 full-text search hit returned from SQLCipher.
@immutable
class SearchHitView {
  const SearchHitView({
    required this.msgId,
    required this.conversationId,
    required this.senderUid,
    required this.sentAtMs,
    required this.body,
  });

  final String msgId;
  final String conversationId;
  final String senderUid;
  final int sentAtMs;
  final String body;
}

/// Live connectivity & RTT telemetry for the active account's home `echo-server`.
@immutable
class NodeHealthView {
  const NodeHealthView({
    required this.nodeHost,
    required this.online,
    required this.rttMs,
    this.error,
  });

  final String nodeHost;
  final bool online;
  final int rttMs;
  final String? error;
}

/// Verifiable post-quantum safety fingerprint for a conversation.
@immutable
class PeerFingerprintView {
  const PeerFingerprintView({
    required this.localAccountId,
    required this.peerId,
    required this.safetyNumber,
    required this.sasCode,
    required this.peerVerifiedOnline,
  });

  final String localAccountId;
  final String peerId;
  final String safetyNumber;
  final String sasCode;
  final bool peerVerifiedOnline;
}

/// Read-only device entry shown in Device Management.
@immutable
class DeviceSummary {
  const DeviceSummary({
    required this.deviceId,
    required this.deviceName,
    required this.platform,
    required this.routeBadge,
    required this.isCurrent,
    required this.fingerprint,
    required this.lastSeenLabel,
  });

  final String deviceId;
  final String deviceName;
  final String platform;
  final String routeBadge;
  final bool isCurrent;
  final String fingerprint;
  final String lastSeenLabel;
}
