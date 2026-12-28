import 'package:flutter/material.dart';
import 'package:flutter_miuix/miuix.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../application/models.dart';
import '../../application/providers.dart';
import '../../infrastructure/i18n/lang_pack_store.dart';
import '../../infrastructure/preferences/ui_prefs_store.dart';
import '../theme/echo_theme_tokens.dart';
import '../widgets/echo_glass_surface.dart';
import '../widgets/window_controls_bar.dart';
import 'settings_page.dart';

/// Production Account Login (OPAQUE zero-knowledge), Registration (with real 24-word BIP-39
/// mnemonic generated in `libecho_crypto`), Mnemonic Recovery, and QR Pairing page.
class AuthPage extends ConsumerStatefulWidget {
  const AuthPage({super.key, this.allowCancel = false});

  final bool allowCancel;

  @override
  ConsumerState<AuthPage> createState() => _AuthPageState();
}

class _AuthPageState extends ConsumerState<AuthPage> {
  int _tabIndex = 0; // 0: Login, 1: Register, 2: Recover / QR Pair
  bool _busy = false;
  String? _error;

  late final TextEditingController _loginIdCtrl;
  final _loginPassCtrl = TextEditingController();

  final _regUserCtrl = TextEditingController();
  final _regHostCtrl = TextEditingController(text: '127.0.0.1:7443');
  final _regPassCtrl = TextEditingController();
  final _regPassConfirmCtrl = TextEditingController();
  final _regInviteCtrl = TextEditingController();
  final _regOtpCtrl = TextEditingController();
  bool _useEmailOtp = false;
  RegistrationResult? _pendingBackup;
  bool _mnemonicConfirmed = false;

  final _recIdCtrl = TextEditingController();
  final _recPassCtrl = TextEditingController();
  final _recMnemonicCtrl = TextEditingController();
  final _qrUriCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    final hint = ref.read(uiPrefsProvider).lastAccountHint ?? '';
    _loginIdCtrl = TextEditingController(text: hint);
  }

  @override
  void dispose() {
    _loginPassCtrl.clear();
    _regPassCtrl.clear();
    _regPassConfirmCtrl.clear();
    _recPassCtrl.clear();
    _recMnemonicCtrl.clear();
    _loginIdCtrl.dispose();
    _loginPassCtrl.dispose();
    _regUserCtrl.dispose();
    _regHostCtrl.dispose();
    _regPassCtrl.dispose();
    _regPassConfirmCtrl.dispose();
    _regInviteCtrl.dispose();
    _regOtpCtrl.dispose();
    _recIdCtrl.dispose();
    _recPassCtrl.dispose();
    _recMnemonicCtrl.dispose();
    _qrUriCtrl.dispose();
    super.dispose();
  }

  Future<void> _completeSignIn(AccountSummary account) async {
    await ref.read(uiPrefsProvider.notifier).rememberLastAccountHint(account.accountId);
    ref.read(activeAccountIdProvider.notifier).state = account.accountId;
    ref.invalidate(accountsProvider);
    ref.invalidate(knownAccountsProvider);
    ref.invalidate(conversationsProvider);
    ref.read(selectedConversationIdProvider.notifier).state = null;
    if (mounted && widget.allowCancel) {
      Navigator.of(context).pop();
    }
  }

  String _formatErr(Object e) => e
      .toString()
      .replaceFirst('Bad state: ', '')
      .replaceFirst('Invalid argument(s): ', '');

  Future<void> _submitLogin() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final acc = await ref.read(echoApiProvider).loginOpaque(
            accountId: _loginIdCtrl.text,
            password: _loginPassCtrl.text,
          );
      _loginPassCtrl.clear();
      await _completeSignIn(acc);
    } on Object catch (e) {
      _loginPassCtrl.clear();
      setState(() => _error = _formatErr(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _submitRegister() async {
    final s = ref.read(stringsProvider);
    if (_regPassCtrl.text != _regPassConfirmCtrl.text) {
      setState(() => _error = s.t('auth.passwordMismatch'));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final res = await ref.read(echoApiProvider).registerAccount(
            username: _regUserCtrl.text,
            nodeHost: _regHostCtrl.text,
            password: _regPassCtrl.text,
            emailOtp: _useEmailOtp ? _regOtpCtrl.text : null,
            inviteCode: _regInviteCtrl.text.trim().isEmpty ? null : _regInviteCtrl.text.trim(),
          );
      _regPassCtrl.clear();
      _regPassConfirmCtrl.clear();
      setState(() {
        _pendingBackup = res;
        _mnemonicConfirmed = false;
      });
    } on Object catch (e) {
      _regPassCtrl.clear();
      _regPassConfirmCtrl.clear();
      setState(() => _error = _formatErr(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _submitRecover() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final acc = await ref.read(echoApiProvider).recoverWithMnemonic(
            accountId: _recIdCtrl.text,
            password: _recPassCtrl.text,
            mnemonic24: _recMnemonicCtrl.text,
          );
      _recPassCtrl.clear();
      _recMnemonicCtrl.clear();
      await _completeSignIn(acc);
    } on Object catch (e) {
      _recPassCtrl.clear();
      _recMnemonicCtrl.clear();
      setState(() => _error = _formatErr(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _submitQrPair() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final acc = await ref.read(echoApiProvider).pairWithQrUri(_qrUriCtrl.text);
      await _completeSignIn(acc);
    } on Object catch (e) {
      setState(() => _error = _formatErr(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final prefs = ref.watch(uiPrefsProvider);
    final tokens = ref.watch(activeThemeTokensProvider);
    final s = ref.watch(stringsProvider);
    final knownAsync = ref.watch(knownAccountsProvider);
    final knownAccounts = knownAsync.valueOrNull ?? const <AccountSummary>[];

    return MiuixScaffold(
      containerColor: tokens.surfaceBgPrimary,
      topBar: MiuixSmallTopAppBar(
        title: widget.allowCancel ? s.t('auth.titleAdd') : s.t('app.title'),
        navigationIcon: widget.allowCancel
            ? MiuixIconButton(
                onPressed: () => Navigator.of(context).maybePop(),
                child: const Icon(Icons.arrow_back),
              )
            : null,
        actions: [
          MiuixIconButton(
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute<void>(builder: (_) => const SettingsPage()),
            ),
            child: Icon(Icons.settings_outlined, color: tokens.textSecondary),
          ),
          EchoWindowControlsRow(tokens: tokens),
        ],
      ),
      content: (padding) => Stack(
        children: [
          Positioned.fill(
            child: DecoratedBox(
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  begin: Alignment.topLeft,
                  end: Alignment.bottomRight,
                  colors: [
                    tokens.surfaceBgPrimary,
                    tokens.accentPrimary.withValues(
                      alpha: tokens.appearance == Brightness.dark ? 0.18 : 0.14,
                    ),
                    tokens.surfaceBgPrimary,
                  ],
                ),
              ),
            ),
          ),
          Center(
            child: SingleChildScrollView(
              padding: padding + const EdgeInsets.all(24),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 480),
                child: _pendingBackup != null
                    ? _buildMnemonicBackupStep(context, prefs, tokens, s, _pendingBackup!)
                    : _buildAuthFormCard(context, prefs, tokens, s, knownAccounts),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildAuthFormCard(
    BuildContext context,
    UiPreferences prefs,
    EchoThemeTokens tokens,
    EchoStrings s,
    List<AccountSummary> knownAccounts,
  ) {
    return EchoGlassSurface(
      prefs: prefs,
      tokens: tokens,
      padding: const EdgeInsets.all(24),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          MiuixText(
            s.t('auth.header'),
            style: TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w700,
              color: tokens.textPrimary,
            ),
          ),
          const SizedBox(height: 6),
          MiuixText(
            s.t('auth.subtitle'),
            style: TextStyle(fontSize: 12, color: tokens.textSecondary),
          ),
          const SizedBox(height: 18),
          MiuixTabRow(
            tabs: [
              s.t('auth.tabLogin'),
              s.t('auth.tabRegister'),
              s.t('auth.tabRecover'),
            ],
            selectedTabIndex: _tabIndex,
            onTabSelected: (i) => setState(() {
              _tabIndex = i;
              _error = null;
            }),
          ),
          const SizedBox(height: 18),
          if (_tabIndex == 0) _buildLoginTab(context, tokens, s, knownAccounts),
          if (_tabIndex == 1) _buildRegisterTab(context, tokens, s),
          if (_tabIndex == 2) _buildRecoverTab(context, tokens, s),
          if (_error != null) ...[
            const SizedBox(height: 12),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: tokens.accentDanger.withValues(alpha: 0.14),
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: tokens.accentDanger.withValues(alpha: 0.45)),
              ),
              child: MiuixText(
                _error!,
                style: TextStyle(color: tokens.accentDanger, fontSize: 12),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildLoginTab(
    BuildContext context,
    EchoThemeTokens tokens,
    EchoStrings s,
    List<AccountSummary> knownAccounts,
  ) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (knownAccounts.isNotEmpty) ...[
          MiuixText(
            s.t('auth.knownAccountsHint'),
            style: TextStyle(fontSize: 12, color: tokens.textSecondary),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final acc in knownAccounts)
                MiuixTextButton(
                  acc.accountId,
                  onPressed: () => setState(() => _loginIdCtrl.text = acc.accountId),
                ),
            ],
          ),
          const SizedBox(height: 12),
        ],
        MiuixTextField(
          controller: _loginIdCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.accountIdLabel'),
          singleLine: true,
        ),
        const SizedBox(height: 12),
        MiuixTextField(
          controller: _loginPassCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.passwordLoginLabel'),
          obscureText: true,
          singleLine: true,
          onSubmitted: (_) => _submitLogin(),
        ),
        const SizedBox(height: 18),
        MiuixTextButton(
          _busy ? s.t('auth.loginBusy') : s.t('auth.loginButton'),
          colors: MiuixButtonDefaults.buttonColorsPrimary(context),
          onPressed: _busy ? null : _submitLogin,
        ),
        if (knownAccounts.isEmpty) ...[
          const SizedBox(height: 10),
          MiuixText(
            s.t('auth.firstTimeHint'),
            style: TextStyle(fontSize: 12, color: tokens.textSecondary),
          ),
        ],
      ],
    );
  }

  Widget _buildRegisterTab(BuildContext context, EchoThemeTokens tokens, EchoStrings s) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        MiuixTextField(
          controller: _regUserCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.usernameLabel'),
          singleLine: true,
        ),
        const SizedBox(height: 12),
        MiuixTextField(
          controller: _regHostCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.nodeHostLabel'),
          singleLine: true,
        ),
        const SizedBox(height: 12),
        MiuixTextField(
          controller: _regPassCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.passwordRegLabel'),
          obscureText: true,
          singleLine: true,
        ),
        const SizedBox(height: 12),
        MiuixTextField(
          controller: _regPassConfirmCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.passwordConfirmLabel'),
          obscureText: true,
          singleLine: true,
        ),
        const SizedBox(height: 10),
        MiuixTextField(
          controller: _regInviteCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.inviteCodeLabel'),
          singleLine: true,
        ),
        const SizedBox(height: 10),
        MiuixSwitchPreference(
          title: s.t('auth.emailOtpToggle'),
          summary: s.t('auth.emailOtpSummary'),
          value: _useEmailOtp,
          onChanged: (v) => setState(() => _useEmailOtp = v),
        ),
        if (_useEmailOtp) ...[
          const SizedBox(height: 8),
          MiuixTextField(
            controller: _regOtpCtrl,
            useLabelAsPlaceholder: true,
          label: s.t('auth.emailOtpLabel'),
            singleLine: true,
          ),
        ],
        const SizedBox(height: 16),
        MiuixTextButton(
          _busy ? s.t('auth.registerBusy') : s.t('auth.registerButton'),
          colors: MiuixButtonDefaults.buttonColorsPrimary(context),
          onPressed: _busy ? null : _submitRegister,
        ),
      ],
    );
  }

  Widget _buildRecoverTab(BuildContext context, EchoThemeTokens tokens, EchoStrings s) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        MiuixText(
          s.t('auth.qrMethodTitle'),
          style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: tokens.textPrimary),
        ),
        const SizedBox(height: 8),
        MiuixTextField(
          controller: _qrUriCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.qrUriLabel'),
          singleLine: true,
        ),
        const SizedBox(height: 8),
        MiuixTextButton(
          s.t('auth.qrPairButton'),
          onPressed: _busy ? null : _submitQrPair,
        ),
        const SizedBox(height: 16),
        const MiuixHorizontalDivider(),
        const SizedBox(height: 16),
        MiuixText(
          s.t('auth.recoverMethodTitle'),
          style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: tokens.textPrimary),
        ),
        const SizedBox(height: 8),
        MiuixTextField(
          controller: _recIdCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.accountIdLabel'),
          singleLine: true,
        ),
        const SizedBox(height: 8),
        MiuixTextField(
          controller: _recPassCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.passwordPlainLabel'),
          obscureText: true,
          singleLine: true,
        ),
        const SizedBox(height: 8),
        MiuixTextField(
          controller: _recMnemonicCtrl,
          useLabelAsPlaceholder: true,
          label: s.t('auth.mnemonicLabel'),
          minLines: 2,
          maxLines: 4,
        ),
        const SizedBox(height: 12),
        MiuixTextButton(
          _busy ? s.t('auth.recoverBusy') : s.t('auth.recoverButton'),
          colors: MiuixButtonDefaults.buttonColorsPrimary(context),
          onPressed: _busy ? null : _submitRecover,
        ),
      ],
    );
  }

  Widget _buildMnemonicBackupStep(
    BuildContext context,
    UiPreferences prefs,
    EchoThemeTokens tokens,
    EchoStrings s,
    RegistrationResult result,
  ) {
    return EchoGlassSurface(
      prefs: prefs,
      tokens: tokens,
      padding: const EdgeInsets.all(24),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          MiuixText(
            s.t('auth.backupTitle'),
            style: TextStyle(
              fontSize: 18,
              fontWeight: FontWeight.w700,
              color: tokens.textPrimary,
            ),
          ),
          const SizedBox(height: 6),
          MiuixText(
            s.t('auth.backupDesc', {'accountId': result.account.accountId}),
            style: TextStyle(fontSize: 12, color: tokens.textSecondary),
          ),
          const SizedBox(height: 14),
          Container(
            padding: const EdgeInsets.all(14),
            decoration: BoxDecoration(
              color: tokens.surfaceBgPrimary,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: tokens.borderSubtle),
            ),
            child: Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                for (var i = 0; i < result.mnemonic24Words.length; i++)
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                    decoration: BoxDecoration(
                      color: tokens.surfaceBgElevated,
                      borderRadius: BorderRadius.circular(8),
                    ),
                    child: MiuixText(
                      '${i + 1}. ${result.mnemonic24Words[i]}',
                      style: TextStyle(
                        fontSize: 12,
                        fontFamily: 'monospace',
                        color: tokens.textPrimary,
                      ),
                    ),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 14),
          MiuixCheckboxPreference(
            title: s.t('auth.backupConfirm'),
            value: _mnemonicConfirmed,
            onChanged: (v) => setState(() => _mnemonicConfirmed = v),
          ),
          const SizedBox(height: 14),
          MiuixTextButton(
            s.t('auth.enterMain'),
            colors: MiuixButtonDefaults.buttonColorsPrimary(context),
            onPressed: _mnemonicConfirmed ? () => _completeSignIn(result.account) : null,
          ),
        ],
      ),
    );
  }
}
