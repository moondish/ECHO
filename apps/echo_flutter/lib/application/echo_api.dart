import 'dart:typed_data';

import 'models.dart';

/// Production backend boundary between Flutter UI (`presentation/` + `application/`)
/// and the native Rust library `libecho_bridge` via `dart:ffi`.
///
/// SECURITY INVARIANT: No method in this contract ever returns private keys, raw session tokens,
/// or SQLCipher master keys.
abstract interface class EchoApi {
  /// Lists locally registered non-secret account profiles discovered on disk.
  Future<List<AccountSummary>> listKnownAccounts();

  /// Authenticates an existing federated account via OPAQUE zero-knowledge login and unlocks its SQLCipher vault.
  Future<AccountSummary> loginOpaque({
    required String accountId,
    required String password,
  });

  /// Registers a new account via OPAQUE + BIP-39 + SQLCipher and returns its 24-word recovery mnemonic.
  Future<RegistrationResult> registerAccount({
    required String username,
    required String nodeHost,
    required String password,
    String? emailOtp,
    String? inviteCode,
  });

  /// Recovers an account when all old devices are offline using password + 24-word mnemonic.
  Future<AccountSummary> recoverWithMnemonic({
    required String accountId,
    required String password,
    required String mnemonic24,
  });

  /// Pairs this device by scanning/pasting an existing device's ephemeral QR pairing URI.
  Future<AccountSummary> pairWithQrUri(String qrUri);

  /// Logs out an account locally and wipes its in-memory session state.
  Future<void> logoutAccount(String accountId);

  /// Lists currently unlocked accounts in memory.
  Future<List<AccountSummary>> listAccounts();

  /// Lists conversations for `accountId`.
  Future<List<ConversationSummary>> listConversations(String accountId);

  /// Creates a new 1v1 or group encrypted conversation (deduplicated by peer).
  Future<ConversationSummary> createConversation({
    required String accountId,
    required String peerId,
    required String title,
    required bool isGroup,
  });

  /// Deletes a conversation and permanently purges its local encrypted SQLCipher messages.
  Future<void> deleteConversation(String accountId, String conversationId);

  /// Updates conversation metadata (rename, pin/unpin, folder, mute, draft, pinned msg, TTL, mark as read).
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
  });

  /// Fetches persisted decrypted messages from SQLCipher for the active conversation.
  Future<List<MessageView>> listMessages(String accountId, String conversationId);

  /// Lists attachment/image messages shared in `conversationId`.
  Future<List<MessageView>> listConversationMedia(String accountId, String conversationId);

  /// Executes local encrypted SQLCipher FTS5 full-text search across all conversations.
  Future<List<SearchHitView>> searchMessages(String accountId, String query);

  /// Sends an encrypted text message through `libecho_bridge` -> `echo-crypto` -> `echo-server` -> SQLCipher.
  Future<MessageView> sendText(
    String accountId,
    String conversationId,
    String text, {
    String? replyToMsgId,
    String? replyToPreview,
  });

  /// Encrypts a local image/file (up to 32 MiB chunked) into `EncryptedChunkStore` and sends it E2EE to the peer.
  Future<MessageView> sendAttachment({
    required String accountId,
    required String conversationId,
    required String filePath,
    String caption = '',
  });

  /// Decrypts an encrypted attachment chunk and writes it to `destPath`. Returns bytes written.
  Future<int> exportAttachment({
    required String accountId,
    required String chunkRef,
    required String destPath,
  });

  /// Recalls/deletes a message locally (tombstone) and notifies peer via E2EE recall control.
  Future<void> recallMessage(String accountId, String conversationId, String msgId);

  /// Edits an outgoing message locally in SQLCipher and delivers an E2EE edit command to peer.
  Future<MessageView> editMessage({
    required String accountId,
    required String conversationId,
    required String msgId,
    required String newText,
  });

  /// Forwards an existing message (or attachment) to another conversation.
  Future<MessageView> forwardMessage({
    required String accountId,
    required String fromConversationId,
    required String msgId,
    required String toConversationId,
  });

  /// Sends an E2EE read receipt up to `upToMsgId`.
  Future<void> sendReadReceipt(String accountId, String conversationId, String upToMsgId);

  /// Sends an ephemeral E2EE typing indicator.
  Future<void> sendTyping(String accountId, String conversationId, {required bool isTyping});

  /// Measures live connectivity and RTT against the account's home `echo-server`.
  Future<NodeHealthView> pingNode(String accountId);

  /// Computes the verifiable post-quantum safety fingerprint for a conversation.
  Future<PeerFingerprintView> getPeerFingerprint(String accountId, String conversationId);

  /// Pulls sealed E2EE envelopes from `echo-server`, decrypts & verifies signatures, persists to SQLCipher,
  /// and acknowledges on the server. Returns the count of newly imported messages.
  Future<int> syncMessages(String accountId);

  /// Waits for real-time server-pushed envelopes via `MailboxWait` up to `timeoutMs`.
  Future<int> waitSyncMessages(String accountId, {int timeoutMs = 1200});

  /// Returns PQ-MLS group roster, epoch, and announcement.
  Future<GroupInfoView> getGroupInfo(String accountId, String conversationId);

  /// Adds a member to a PQ-MLS group and advances its epoch.
  Future<GroupInfoView> groupAddMember(String accountId, String conversationId, String memberId);

  /// Removes a member from a PQ-MLS group and advances its epoch (PCS).
  Future<GroupInfoView> groupRemoveMember(String accountId, String conversationId, String memberId);

  /// Updates a PQ-MLS group's announcement.
  Future<GroupInfoView> groupUpdateAnnouncement(
    String accountId,
    String conversationId,
    String announcement,
  );

  /// Toggles multi-hop group member message relay forwarding for a PQ-MLS group.
  Future<GroupInfoView> groupSetRelay(
    String accountId,
    String conversationId, {
    required bool enabled,
  });

  /// Returns the live vector topology graph for `accountId` (all contacts & groups).
  Future<TopologyGraphView> getTopologyGraph(String accountId);

  /// Initiates an SFrame E2EE call (`echo-av`).
  Future<ActiveCallView> startCall(
    String accountId,
    String conversationId, {
    bool videoEnabled = false,
  });

  /// Answers a ringing SFrame E2EE call.
  Future<ActiveCallView> answerCall(String accountId, String callId);

  /// Ends an active or ringing SFrame E2EE call.
  Future<void> endCall(String accountId, String callId);

  /// Rotates the SFrame key epoch on an active encrypted call (`WP-19`).
  Future<ActiveCallView> rotateCallKeyEpoch(String accountId, String callId);

  /// Issues a single-session loopback HTTP Range streaming URL for `chunkRef` (`WP-19`).
  Future<MediaStreamGrantView> issueMediaStreamGrant(String accountId, String chunkRef);

  /// Revokes a previously issued loopback media stream grant (`WP-19`).
  Future<bool> revokeMediaStreamGrant(String tokenId);

  /// Approves a new device's QR pairing URI and uploads the encrypted migration bundle (`WP-18`).
  Future<QrPairingApprovalView> approveQrPairing(
    String accountId,
    String qrUri, {
    String? newDeviceLabel,
  });

  /// Sends a stranger introduction request to `recipientUid` (`WP-15`).
  Future<void> sendStrangerRequest(String accountId, String recipientUid, String introText);

  /// Lists pending stranger contact requests for `accountId` (`WP-15`).
  Future<List<StrangerRequestView>> listStrangerRequests(String accountId);

  /// Accepts or rejects a pending stranger contact request (`WP-15`).
  Future<void> decideStrangerRequest(
    String accountId,
    String requestId, {
    required bool accept,
  });

  /// Fetches `.well-known/echo-node` discovery metadata for `nodeHost` (`WP-17`).
  Future<NodeDescriptorView> fetchNodeDescriptor(String nodeHost);

  /// Lists active/ringing SFrame E2EE calls.
  Future<List<ActiveCallView>> getActiveCalls(String accountId);

  /// Lists installed WASM mods (`echo-wasm-host`).
  Future<List<WasmModView>> listWasmMods(String accountId);

  /// Validates and installs a WASM mod manifest JSON.
  Future<WasmModView> installWasmMod(String accountId, String manifestJson);

  /// Enables or disables an installed WASM mod.
  Future<WasmModView> toggleWasmMod(String accountId, String modId, {required bool enabled});

  /// Removes a custom WASM mod.
  Future<void> removeWasmMod(String accountId, String modId);

  /// Executes a sandboxed WASM slash command and delivers the validated card E2EE.
  Future<MessageView> sendWasmSlashCommand({
    required String accountId,
    required String conversationId,
    required String modId,
    required String cmd,
    required String args,
  });

  /// Exports a passphrase-encrypted `.echobak` vault snapshot. Returns message count exported.
  Future<int> exportEncryptedBackup({
    required String accountId,
    required String destPath,
    required String passphrase,
  });

  /// Imports and merges an encrypted `.echobak` vault snapshot. Returns message count imported.
  Future<int> importEncryptedBackup({
    required String accountId,
    required String srcPath,
    required String passphrase,
  });

  /// Lists local encrypted security audit events.
  Future<List<SecurityAuditEntryView>> listSecurityAudit(String accountId);

  /// Updates the four-dimensional multi-select crypto policy for a conversation.
  Future<void> updateConversationPolicy(
    String accountId,
    String conversationId,
    MultiSelectPolicyView policy, {
    required bool dualSignedApproved,
  });

  /// Returns current adaptive overlay routing status and active topology policy.
  Future<RouteStatusView> getRouteStatus();

  /// Updates user-selected [TopologyPolicyMode].
  Future<void> setTopologyPolicy(TopologyPolicyMode mode, {int maxHops = 4});

  /// Updates user-selected [PowerMeshPolicyTier].
  Future<void> setPowerPolicy(PowerMeshPolicyTier tier);

  /// Lists registered devices for the active account.
  Future<List<DeviceSummary>> listDevices(String accountId);

  /// Revokes a remote device.
  Future<void> revokeDevice(String accountId, String deviceId);

  /// Generates an ephemeral QR pairing offer URI.
  Future<String> createQrPairingOffer(String accountId);

  /// Reads decrypted media chunk bytes directly as raw bytes (never Base64).
  Future<Uint8List> readDecryptedChunk(String accountId, String chunkRef);

  /// Validates an `.echotheme.json` document on the Rust side before applying.
  Future<void> validateThemeJson(String rawJson);

  /// Dispatches a slash command or interactive button action to a sandboxed WASM mod
  /// and broadcasts stateful E2EE `card_action` updates when `targetMsgId` is supplied.
  Future<String> invokeWasmModAction(
    String modId,
    String actionId, {
    String? accountId,
    String? conversationId,
    String? targetMsgId,
  });

  /// Stream of live route status updates pushed from Rust `libecho_bridge`.
  Stream<RouteStatusView> watchRouteStatus();
}
