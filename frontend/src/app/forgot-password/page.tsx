'use client';

import { useState, useRef, useEffect, Suspense } from 'react';
import {
    Key,
    RefreshCw,
    ArrowLeft,
    AlertTriangle,
    Upload,
    Mail,
    HelpCircle,
    Loader2,
    CheckCircle2,
    Info,
    ShieldCheck,
    ChevronRight,
    Terminal,
} from 'lucide-react';
import { Input } from '@/components/Input';
import { Logo } from '@/components/Logo';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { motion } from 'framer-motion';
import api from '@/services/api';
import {
    generateSalt,
    encodeBinary,
    deriveAuthHash,
    deriveKey,
    deriveRecoveryWrappingKey,
    deriveRecoveryAuthHash,
    unwrapVaultKey,
    wrapVaultKey,
    generateVaultKey,
} from '@/utils/crypto';
import {
    normalizeRecoveryKey,
    isValidRecoveryKeyFormat,
    parseRecoveryKitFile,
    generateRecoveryKey,
} from '@/utils/recoveryKit';
import { RecoveryKitModal } from '@/components/RecoveryKitModal';
import { useCrypto } from '@/components/CryptoContext';

type RecoveryMode = 'choose' | 'recovery_key' | 'hint' | 'account_reset';

const RESET_CONFIRM_PHRASE = 'RESET MY VAULT';
const DEFAULT_COOLDOWN_SEC = 60;

function extractRetrySeconds(msg: string): number | null {
    const match = msg.match(/wait\s+(\d+)\s*s/i);
    return match ? Number(match[1]) : null;
}

function ForgotPasswordInner() {
    const searchParams = useSearchParams();
    const initialEmail = searchParams.get('email') || '';

    const [mode, setMode] = useState<RecoveryMode>('choose');
    const [formData, setFormData] = useState({
        email: initialEmail,
        recoveryKey: '',
        newPassword: '',
        confirmPassword: '',
        otp: '',
        confirmResetText: '',
    });
    const [otpSent, setOtpSent] = useState(false);
    const [otpCooldown, setOtpCooldown] = useState(0);
    const [hintCooldown, setHintCooldown] = useState(0);
    const [sendingOtp, setSendingOtp] = useState(false);
    const [sendingHint, setSendingHint] = useState(false);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [success, setSuccess] = useState<string | null>(null);
    const [infoNote, setInfoNote] = useState<string | null>(null);
    const [devModeNotice, setDevModeNotice] = useState(false);
    const [noKitDetected, setNoKitDetected] = useState(false);
    const [newKitAfterReset, setNewKitAfterReset] = useState<string | null>(null);
    const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
    const fileInputRef = useRef<HTMLInputElement>(null);
    const router = useRouter();
    const { setSessionKey } = useCrypto();

    // Sync query-param email if it arrives after hydration
    useEffect(() => {
        if (initialEmail && !formData.email) {
            setFormData((prev) => ({ ...prev, email: initialEmail }));
        }
    }, [initialEmail]); // eslint-disable-line react-hooks/exhaustive-deps

    // Live countdown timers for OTP & Hint anti-spam cooldowns
    useEffect(() => {
        if (otpCooldown <= 0 && hintCooldown <= 0) return;
        const timer = window.setInterval(() => {
            setOtpCooldown((prev) => (prev > 0 ? prev - 1 : 0));
            setHintCooldown((prev) => (prev > 0 ? prev - 1 : 0));
        }, 1000);
        return () => window.clearInterval(timer);
    }, [otpCooldown, hintCooldown]);

    const clearAlerts = () => {
        setError(null);
        setSuccess(null);
        setInfoNote(null);
        setDevModeNotice(false);
        setNoKitDetected(false);
    };

    const goToMode = (nextMode: RecoveryMode) => {
        clearAlerts();
        setMode(nextMode);
    };

    const handleKitUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
        const file = e.target.files?.[0];
        if (!file) return;
        clearAlerts();

        try {
            const parsed = await parseRecoveryKitFile(file);
            setFormData((prev) => ({
                ...prev,
                email: parsed.email || prev.email,
                recoveryKey: parsed.recoveryKey,
            }));
            setUploadedFileName(file.name);
            setInfoNote(`Loaded Recovery Key from ${file.name}. Now choose your new Master Password below.`);
        } catch (err: unknown) {
            const message = err instanceof Error ? err.message : 'Could not read Recovery Kit file.';
            setError(message);
        } finally {
            if (fileInputRef.current) fileInputRef.current.value = '';
        }
    };

    const handleRecoveryReset = async (e: React.FormEvent) => {
        e.preventDefault();
        clearAlerts();

        if (!formData.email.trim()) {
            setError('Please enter your account email address.');
            return;
        }
        if (formData.newPassword.length < 8) {
            setError('New Master Password must be at least 8 characters long.');
            return;
        }
        if (formData.newPassword !== formData.confirmPassword) {
            setError('New passwords do not match.');
            return;
        }

        const normalizedKey = normalizeRecoveryKey(formData.recoveryKey);
        if (!isValidRecoveryKeyFormat(normalizedKey)) {
            setError(
                'That does not look like an Alyra Lock Recovery Key. Upload your AlyraLock-Recovery-Kit.txt file or enter the key starting with ALYRA-...'
            );
            return;
        }

        setLoading(true);
        try {
            const bundleRes = await api.get(
                `/auth/recovery-bundle/${encodeURIComponent(formData.email.trim())}`
            );
            const bundle = bundleRes.data;

            if (!bundle?.hasRecoveryKey) {
                setNoKitDetected(true);
                setError(
                    'No Emergency Recovery Kit is registered for this email. If you used GitHub sign-in or created this account earlier, use "Reset Vault via Email OTP" instead.'
                );
                return;
            }

            const newSaltBytes = generateSalt();
            const newVaultSalt = encodeBinary(newSaltBytes.buffer as ArrayBuffer);
            const newAuthHash = await deriveAuthHash(formData.newPassword, newVaultSalt);

            if (
                bundle.hasEnvelopeRecovery &&
                bundle.recoveryKeySalt &&
                bundle.encryptedVaultKeyByRecovery &&
                bundle.recoveryKeyIv
            ) {
                const recoveryWrappingKey = await deriveRecoveryWrappingKey(
                    normalizedKey,
                    bundle.recoveryKeySalt
                );
                let restoredDEK: CryptoKey;
                try {
                    restoredDEK = await unwrapVaultKey(
                        bundle.encryptedVaultKeyByRecovery,
                        bundle.recoveryKeyIv,
                        recoveryWrappingKey
                    );
                } catch {
                    setError('Invalid Recovery Key. Please check the file or characters and try again.');
                    return;
                }

                const recoveryAuthHash = await deriveRecoveryAuthHash(
                    normalizedKey,
                    bundle.recoveryKeySalt
                );
                const newPasswordWrappingKey = await deriveKey(
                    formData.newPassword,
                    newSaltBytes.buffer as ArrayBuffer
                );
                const newPasswordWrapped = await wrapVaultKey(restoredDEK, newPasswordWrappingKey);

                await api.post('/auth/reset-password', {
                    email: formData.email.trim(),
                    recoveryAuthHash,
                    newAuthHash,
                    newVaultSalt,
                    encryptedVaultKey: newPasswordWrapped.wrappedKey,
                    vaultKeyIv: newPasswordWrapped.iv,
                });

                localStorage.setItem('zk_vault_salt', newVaultSalt);
                localStorage.removeItem('zk_verify_token');
                setSessionKey(restoredDEK, true);

                setSuccess('Master Password restored! All of your saved passwords are intact. Redirecting...');
                setTimeout(() => router.push('/dashboard'), 1600);
            } else {
                await api.post('/auth/reset-password', {
                    email: formData.email.trim(),
                    recoveryKey: normalizedKey,
                    newAuthHash,
                    newVaultSalt,
                });

                localStorage.setItem('zk_vault_salt', newVaultSalt);
                localStorage.removeItem('zk_verify_token');

                setSuccess(
                    'Login password reset! Because this was an older v1 account without a Recovery Envelope, please set up a new Recovery Kit inside Dashboard Security Settings.'
                );
                setTimeout(() => router.push('/dashboard'), 2200);
            }
        } catch (err: unknown) {
            const msg = typeof err === 'string' ? err : err instanceof Error ? err.message : 'Failed to reset master password.';
            setError(msg);
        } finally {
            setLoading(false);
        }
    };

    const handleSendHint = async (e?: React.FormEvent) => {
        if (e) e.preventDefault();
        clearAlerts();
        if (!formData.email.trim()) {
            setError('Enter your email address first to receive your password hint.');
            return;
        }
        if (hintCooldown > 0) return;

        setSendingHint(true);
        try {
            const res = await api.post('/auth/send-hint', { email: formData.email.trim() });
            setInfoNote(
                res.data?.message || 'If a hint is configured for this account, it has been sent to your email.'
            );
            setDevModeNotice(Boolean(res.data?.devFallback));
            setHintCooldown(Number(res.data?.retryAfterSec) || DEFAULT_COOLDOWN_SEC);
        } catch (err: unknown) {
            const msg = typeof err === 'string' ? err : err instanceof Error ? err.message : 'Could not send password hint.';
            const waitSec = extractRetrySeconds(msg);
            if (waitSec) setHintCooldown(waitSec);
            setError(msg);
        } finally {
            setSendingHint(false);
        }
    };

    const handleSendOtp = async () => {
        clearAlerts();
        if (!formData.email.trim()) {
            setError('Please enter your account email address first.');
            return;
        }
        if (otpCooldown > 0) return;

        setSendingOtp(true);
        try {
            const res = await api.post('/auth/request-reset-otp', { email: formData.email.trim() });
            setOtpSent(true);
            setInfoNote(res.data?.message || 'Verification code sent to your email.');
            setDevModeNotice(Boolean(res.data?.devFallback));
            setOtpCooldown(Number(res.data?.retryAfterSec) || DEFAULT_COOLDOWN_SEC);
        } catch (err: unknown) {
            const msg = typeof err === 'string' ? err : err instanceof Error ? err.message : 'Could not send verification code.';
            const waitSec = extractRetrySeconds(msg);
            if (waitSec) setOtpCooldown(waitSec);
            setError(msg);
        } finally {
            setSendingOtp(false);
        }
    };

    const handleAccountReset = async (e: React.FormEvent) => {
        e.preventDefault();
        clearAlerts();

        if (!otpSent || !/^\d{6}$/.test(formData.otp.trim())) {
            setError('Please enter the 6-digit verification code sent to your email.');
            return;
        }
        if (formData.newPassword.length < 8) {
            setError('New Master Password must be at least 8 characters long.');
            return;
        }
        if (formData.newPassword !== formData.confirmPassword) {
            setError('New passwords do not match.');
            return;
        }
        if (formData.confirmResetText.trim() !== RESET_CONFIRM_PHRASE) {
            setError(`Please type "${RESET_CONFIRM_PHRASE}" exactly to confirm resetting your vault.`);
            return;
        }

        setLoading(true);
        try {
            const newSaltBytes = generateSalt();
            const newVaultSalt = encodeBinary(newSaltBytes.buffer as ArrayBuffer);
            const newAuthHash = await deriveAuthHash(formData.newPassword, newVaultSalt);

            const freshVaultKey = await generateVaultKey();
            const newPasswordWrappingKey = await deriveKey(
                formData.newPassword,
                newSaltBytes.buffer as ArrayBuffer
            );
            const passwordWrapped = await wrapVaultKey(freshVaultKey, newPasswordWrappingKey);

            const freshRecoveryKey = generateRecoveryKey();
            const recoverySaltBytes = generateSalt();
            const recoveryKeySalt = encodeBinary(recoverySaltBytes.buffer as ArrayBuffer);
            const recoveryWrappingKey = await deriveRecoveryWrappingKey(
                freshRecoveryKey,
                recoveryKeySalt
            );
            const recoveryWrapped = await wrapVaultKey(freshVaultKey, recoveryWrappingKey);
            const recoveryAuthHash = await deriveRecoveryAuthHash(freshRecoveryKey, recoveryKeySalt);

            await api.post('/auth/reset-account', {
                email: formData.email.trim(),
                otp: formData.otp.trim(),
                confirmReset: RESET_CONFIRM_PHRASE,
                newAuthHash,
                newVaultSalt,
                recoveryAuthHash,
                encryptedVaultKey: passwordWrapped.wrappedKey,
                vaultKeyIv: passwordWrapped.iv,
                encryptedVaultKeyByRecovery: recoveryWrapped.wrappedKey,
                recoveryKeyIv: recoveryWrapped.iv,
                recoveryKeySalt,
            });

            localStorage.setItem('zk_vault_salt', newVaultSalt);
            localStorage.removeItem('zk_verify_token');
            setSessionKey(freshVaultKey, true);
            setNewKitAfterReset(freshRecoveryKey);
        } catch (err: unknown) {
            const msg = typeof err === 'string' ? err : err instanceof Error ? err.message : 'Account reset failed.';
            setError(msg);
        } finally {
            setLoading(false);
        }
    };

    const isConfirmResetReady = formData.confirmResetText.trim() === RESET_CONFIRM_PHRASE;

    return (
        <div className="min-h-screen bg-white text-[#192837] flex flex-col items-center justify-center p-6 font-sans selection:bg-[#7342E2]/20">
            <motion.div
                initial={{ opacity: 0, y: 20 }}
                animate={{ opacity: 1, y: 0 }}
                className="w-full max-w-md space-y-6 relative z-10"
            >
                {/* Header */}
                <div className="text-center space-y-3">
                    <div className="inline-flex items-center justify-center">
                        <Logo size={44} color="#192837" />
                    </div>
                    <div>
                        <h1 className="font-heading text-3xl font-bold text-[#192837] tracking-tight">
                            Account Recovery
                        </h1>
                        <p className="text-[#192837]/60 text-xs font-mono uppercase tracking-widest mt-1">
                            Zero-Knowledge Master Password Reset
                        </p>
                    </div>
                </div>

                {/* Card */}
                <div className="bg-[#F2F2EE] border border-[#192837]/10 p-6 sm:p-7 rounded-[24px] shadow-[0_10px_30px_-10px_rgba(25,40,55,0.08)] space-y-4">
                    {mode === 'choose' && (
                        <div className="space-y-3.5">
                            <p className="text-xs text-[#192837]/75 text-center leading-relaxed">
                                Choose the best way to regain access. Because Alyra Lock is <strong>Zero-Knowledge</strong>, your server never stores your Master Password.
                            </p>

                            {/* Path 1: Recovery Kit */}
                            <button
                                type="button"
                                onClick={() => goToMode('recovery_key')}
                                className="w-full text-left p-4 bg-white hover:bg-emerald-50/50 border border-[#192837]/10 hover:border-emerald-300 rounded-2xl transition-all group flex items-start gap-3.5 shadow-xs"
                            >
                                <div className="w-10 h-10 rounded-xl bg-emerald-100 text-emerald-700 flex items-center justify-center shrink-0">
                                    <Key size={18} />
                                </div>
                                <div className="flex-1 min-w-0 space-y-1">
                                    <div className="flex items-center justify-between gap-2">
                                        <span className="text-sm font-bold text-[#192837]">
                                            Use Recovery Kit (.txt / Key)
                                        </span>
                                        <ChevronRight
                                            size={16}
                                            className="text-[#192837]/40 group-hover:text-emerald-700 group-hover:translate-x-0.5 transition-all shrink-0"
                                        />
                                    </div>
                                    <span className="inline-block px-2 py-0.5 rounded-full bg-emerald-100 text-emerald-800 text-[10px] font-mono font-bold uppercase tracking-wider">
                                        Keeps 100% Passwords
                                    </span>
                                    <p className="text-[11px] text-[#192837]/65 leading-snug">
                                        Upload your downloaded <code className="font-mono text-[#192837]">AlyraLock-Recovery-Kit.txt</code> file or paste your key.
                                    </p>
                                </div>
                            </button>

                            {/* Path 2: Password Hint */}
                            <button
                                type="button"
                                onClick={() => goToMode('hint')}
                                className="w-full text-left p-4 bg-white hover:bg-[#7342E2]/5 border border-[#192837]/10 hover:border-[#7342E2]/40 rounded-2xl transition-all group flex items-start gap-3.5 shadow-xs"
                            >
                                <div className="w-10 h-10 rounded-xl bg-[#7342E2]/10 text-[#7342E2] flex items-center justify-center shrink-0">
                                    <HelpCircle size={18} />
                                </div>
                                <div className="flex-1 min-w-0 space-y-1">
                                    <div className="flex items-center justify-between gap-2">
                                        <span className="text-sm font-bold text-[#192837]">
                                            Email My Password Hint
                                        </span>
                                        <ChevronRight
                                            size={16}
                                            className="text-[#192837]/40 group-hover:text-[#7342E2] group-hover:translate-x-0.5 transition-all shrink-0"
                                        />
                                    </div>
                                    <span className="inline-block px-2 py-0.5 rounded-full bg-[#7342E2]/10 text-[#7342E2] text-[10px] font-mono font-bold uppercase tracking-wider">
                                        Safe &amp; Non-Destructive
                                    </span>
                                    <p className="text-[11px] text-[#192837]/65 leading-snug">
                                        We&rsquo;ll send the optional hint you saved at signup straight to your inbox.
                                    </p>
                                </div>
                            </button>

                            {/* Path 3: Lost Both -> Email OTP Reset */}
                            <button
                                type="button"
                                onClick={() => goToMode('account_reset')}
                                className="w-full text-left p-4 bg-white hover:bg-rose-50/50 border border-[#192837]/10 hover:border-rose-300 rounded-2xl transition-all group flex items-start gap-3.5 shadow-xs"
                            >
                                <div className="w-10 h-10 rounded-xl bg-rose-100 text-rose-700 flex items-center justify-center shrink-0">
                                    <RefreshCw size={18} />
                                </div>
                                <div className="flex-1 min-w-0 space-y-1">
                                    <div className="flex items-center justify-between gap-2">
                                        <span className="text-sm font-bold text-[#192837]">
                                            Lost Password &amp; Recovery Kit?
                                        </span>
                                        <ChevronRight
                                            size={16}
                                            className="text-[#192837]/40 group-hover:text-rose-700 group-hover:translate-x-0.5 transition-all shrink-0"
                                        />
                                    </div>
                                    <span className="inline-block px-2 py-0.5 rounded-full bg-rose-100 text-rose-800 text-[10px] font-mono font-bold uppercase tracking-wider">
                                        Email OTP &bull; Resets Vault
                                    </span>
                                    <p className="text-[11px] text-[#192837]/65 leading-snug">
                                        Verify ownership with a 6-digit email code to start fresh with a new password and new Recovery Kit.
                                    </p>
                                </div>
                            </button>

                            <div className="p-3 bg-white/70 border border-[#192837]/10 rounded-xl flex items-start gap-2 text-[11px] text-[#192837]/70 leading-relaxed">
                                <ShieldCheck size={15} className="text-emerald-600 shrink-0 mt-0.5" />
                                <span>
                                    <strong>Privacy guarantee:</strong> Even if someone hacks your email inbox, old encrypted vault passwords can never be read via Email OTP.
                                </span>
                            </div>
                        </div>
                    )}

                    {mode === 'recovery_key' && (
                        <form onSubmit={handleRecoveryReset} className="space-y-4">
                            <button
                                type="button"
                                onClick={() => goToMode('choose')}
                                className="inline-flex items-center gap-1.5 text-[11px] font-mono font-semibold text-[#192837]/65 hover:text-[#192837] transition-colors"
                            >
                                <ArrowLeft size={13} /> All recovery options
                            </button>

                            <div className="p-3.5 bg-white border border-[#192837]/10 rounded-xl space-y-2.5">
                                <div className="flex items-start gap-2 text-[11px] text-[#192837]/75 leading-relaxed">
                                    <Info size={15} className="text-[#7342E2] shrink-0 mt-0.5" />
                                    <span>
                                        Upload the <code className="font-mono text-[#192837] font-semibold">AlyraLock-Recovery-Kit.txt</code> file you downloaded at signup to keep <strong>all saved passwords intact</strong>.
                                    </span>
                                </div>
                                <input
                                    type="file"
                                    ref={fileInputRef}
                                    accept=".txt"
                                    onChange={handleKitUpload}
                                    className="hidden"
                                />
                                <button
                                    type="button"
                                    onClick={() => fileInputRef.current?.click()}
                                    className="w-full h-9 text-xs font-semibold bg-[#7342E2]/10 hover:bg-[#7342E2]/20 text-[#7342E2] border border-[#7342E2]/25 rounded-full flex items-center justify-center gap-2 transition-all"
                                >
                                    <Upload size={14} />
                                    {uploadedFileName ? `Loaded: ${uploadedFileName}` : 'Upload Recovery Kit (.txt)'}
                                </button>
                            </div>

                            <Input
                                label="Email Address"
                                type="email"
                                placeholder="name@example.com"
                                required
                                value={formData.email}
                                onChange={(e) => setFormData({ ...formData, email: e.target.value })}
                            />
                            <Input
                                label="Emergency Recovery Key"
                                type="text"
                                placeholder="ALYRA-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
                                required
                                value={formData.recoveryKey}
                                onChange={(e) => setFormData({ ...formData, recoveryKey: e.target.value })}
                            />
                            <Input
                                label="New Master Password"
                                type="password"
                                placeholder="Min 8 characters (12+ recommended)"
                                required
                                value={formData.newPassword}
                                onChange={(e) => setFormData({ ...formData, newPassword: e.target.value })}
                            />
                            <Input
                                label="Confirm New Master Password"
                                type="password"
                                placeholder="Repeat new master password"
                                required
                                value={formData.confirmPassword}
                                onChange={(e) => setFormData({ ...formData, confirmPassword: e.target.value })}
                            />

                            {infoNote && (
                                <div className="p-3 bg-indigo-50 border border-indigo-200 rounded-xl flex items-start gap-2">
                                    <CheckCircle2 size={15} className="text-indigo-700 shrink-0 mt-0.5" />
                                    <p className="text-xs text-indigo-900 font-medium">{infoNote}</p>
                                </div>
                            )}

                            {error && (
                                <div className="p-3 bg-rose-100 border border-rose-300 rounded-xl space-y-2">
                                    <p className="text-xs text-rose-800 font-mono text-center font-semibold">{error}</p>
                                    {noKitDetected && (
                                        <button
                                            type="button"
                                            onClick={() => goToMode('account_reset')}
                                            className="w-full py-1.5 text-[11px] font-bold text-rose-900 bg-white/80 hover:bg-white rounded-full border border-rose-300 transition-all"
                                        >
                                            Switch to Reset Vault (Email OTP) &rarr;
                                        </button>
                                    )}
                                </div>
                            )}

                            {success && (
                                <div className="p-3 bg-emerald-100 border border-emerald-300 rounded-xl">
                                    <p className="text-xs text-emerald-800 font-mono text-center font-semibold">{success}</p>
                                </div>
                            )}

                            <button
                                type="submit"
                                className="w-full h-11 text-sm font-semibold bg-[#7342E2] hover:bg-[#6836D1] text-white rounded-full shadow-md transition-all active:scale-95 flex items-center justify-center gap-2"
                                disabled={loading}
                            >
                                {loading ? <><Loader2 size={16} className="animate-spin" /> Restoring Vault...</> : 'Restore Master Password'}
                            </button>

                            <div className="flex items-center justify-between pt-1 text-[11px]">
                                <button
                                    type="button"
                                    onClick={() => goToMode('hint')}
                                    className="text-[#7342E2] font-semibold hover:underline"
                                >
                                    Need password hint?
                                </button>
                                <button
                                    type="button"
                                    onClick={() => goToMode('account_reset')}
                                    className="text-[#192837]/65 hover:text-rose-700 font-semibold hover:underline"
                                >
                                    Lost Recovery Kit?
                                </button>
                            </div>
                        </form>
                    )}

                    {mode === 'hint' && (
                        <form onSubmit={handleSendHint} className="space-y-4">
                            <button
                                type="button"
                                onClick={() => goToMode('choose')}
                                className="inline-flex items-center gap-1.5 text-[11px] font-mono font-semibold text-[#192837]/65 hover:text-[#192837] transition-colors"
                            >
                                <ArrowLeft size={13} /> All recovery options
                            </button>

                            <div className="p-3.5 bg-white border border-[#192837]/10 rounded-xl flex items-start gap-2.5 text-[11px] text-[#192837]/75 leading-relaxed">
                                <HelpCircle size={15} className="text-[#7342E2] shrink-0 mt-0.5" />
                                <span>
                                    For your privacy, hints are <strong>never shown on this page</strong>. If you saved a hint during signup or in Security Settings, we&rsquo;ll email it directly to your inbox.
                                </span>
                            </div>

                            <Input
                                label="Account Email Address"
                                type="email"
                                placeholder="name@example.com"
                                required
                                value={formData.email}
                                onChange={(e) => setFormData({ ...formData, email: e.target.value })}
                            />

                            {devModeNotice && (
                                <div className="p-3 bg-amber-50 border border-amber-300 rounded-xl flex items-start gap-2 text-[11px] text-amber-900">
                                    <Terminal size={14} className="shrink-0 mt-0.5" />
                                    <span>Local dev mode: no SMTP configured yet, so the hint was logged in the backend console.</span>
                                </div>
                            )}

                            {infoNote && (
                                <div className="p-3 bg-indigo-50 border border-indigo-200 rounded-xl flex items-start gap-2">
                                    <CheckCircle2 size={15} className="text-indigo-700 shrink-0 mt-0.5" />
                                    <p className="text-xs text-indigo-900 font-medium">{infoNote}</p>
                                </div>
                            )}

                            {error && (
                                <div className="p-3 bg-rose-100 border border-rose-300 rounded-xl">
                                    <p className="text-xs text-rose-800 font-mono text-center font-semibold">{error}</p>
                                </div>
                            )}

                            <button
                                type="submit"
                                disabled={sendingHint || hintCooldown > 0}
                                className="w-full h-11 text-sm font-semibold bg-[#7342E2] hover:bg-[#6836D1] disabled:opacity-50 text-white rounded-full shadow-md transition-all active:scale-95 flex items-center justify-center gap-2"
                            >
                                {sendingHint ? (
                                    <><Loader2 size={16} className="animate-spin" /> Sending Hint...</>
                                ) : hintCooldown > 0 ? (
                                    `Resend available in ${hintCooldown}s`
                                ) : (
                                    <><Mail size={15} /> Email My Password Hint</>
                                )}
                            </button>

                            <div className="flex items-center justify-between pt-1 text-[11px]">
                                <button
                                    type="button"
                                    onClick={() => goToMode('recovery_key')}
                                    className="text-emerald-700 font-semibold hover:underline"
                                >
                                    Have Recovery Kit?
                                </button>
                                <button
                                    type="button"
                                    onClick={() => goToMode('account_reset')}
                                    className="text-[#192837]/65 hover:text-rose-700 font-semibold hover:underline"
                                >
                                    Still can&rsquo;t recall? Reset Vault
                                </button>
                            </div>
                        </form>
                    )}

                    {mode === 'account_reset' && (
                        <form onSubmit={handleAccountReset} className="space-y-4">
                            <button
                                type="button"
                                onClick={() => goToMode('choose')}
                                className="inline-flex items-center gap-1.5 text-[11px] font-mono font-semibold text-[#192837]/65 hover:text-[#192837] transition-colors"
                            >
                                <ArrowLeft size={13} /> All recovery options
                            </button>

                            <div className="p-4 bg-rose-100 border border-rose-300 rounded-xl space-y-1.5">
                                <div className="flex items-center gap-2 text-rose-800 font-bold text-xs">
                                    <AlertTriangle size={16} />
                                    <span>Zero-Knowledge Vault Reset Warning</span>
                                </div>
                                <p className="text-[11px] text-rose-900/85 leading-relaxed font-body">
                                    Without your Master Password or Recovery Kit, old encrypted passwords cannot be decrypted. After verifying a <strong>6-digit Email OTP</strong>, old unreadable entries are permanently wiped and you receive a fresh vault &amp; new Recovery Kit.
                                </p>
                            </div>

                            <div className="space-y-2">
                                <Input
                                    label="Email Address"
                                    type="email"
                                    placeholder="name@example.com"
                                    required
                                    value={formData.email}
                                    onChange={(e) => setFormData({ ...formData, email: e.target.value })}
                                />
                                <button
                                    type="button"
                                    disabled={sendingOtp || otpCooldown > 0}
                                    onClick={handleSendOtp}
                                    className="w-full h-10 text-xs font-semibold bg-white hover:bg-slate-50 disabled:opacity-55 text-[#192837] border border-[#192837]/15 rounded-full flex items-center justify-center gap-2 transition-all"
                                >
                                    {sendingOtp ? (
                                        <><Loader2 size={14} className="animate-spin" /> Sending Code...</>
                                    ) : otpCooldown > 0 ? (
                                        `Resend code in ${otpCooldown}s`
                                    ) : (
                                        <>
                                            <Mail size={14} />
                                            {otpSent ? 'Resend 6-Digit Verification Code' : 'Send 6-Digit Verification Code'}
                                        </>
                                    )}
                                </button>
                            </div>

                            {devModeNotice && (
                                <div className="p-3 bg-amber-50 border border-amber-300 rounded-xl flex items-start gap-2 text-[11px] text-amber-900">
                                    <Terminal size={14} className="shrink-0 mt-0.5" />
                                    <span>Local dev mode: no SMTP configured yet, so the 6-digit OTP was logged in the backend console.</span>
                                </div>
                            )}

                            {otpSent && (
                                <>
                                    <Input
                                        label="6-Digit Email Verification Code"
                                        type="text"
                                        placeholder="123456"
                                        maxLength={6}
                                        required
                                        value={formData.otp}
                                        onChange={(e) => setFormData({ ...formData, otp: e.target.value.replace(/\D/g, '') })}
                                    />
                                    <Input
                                        label="New Master Password"
                                        type="password"
                                        placeholder="Min 8 characters (12+ recommended)"
                                        required
                                        value={formData.newPassword}
                                        onChange={(e) => setFormData({ ...formData, newPassword: e.target.value })}
                                    />
                                    <Input
                                        label="Confirm New Master Password"
                                        type="password"
                                        placeholder="Repeat new master password"
                                        required
                                        value={formData.confirmPassword}
                                        onChange={(e) => setFormData({ ...formData, confirmPassword: e.target.value })}
                                    />
                                    <Input
                                        label={`Type "${RESET_CONFIRM_PHRASE}" to confirm`}
                                        type="text"
                                        placeholder={RESET_CONFIRM_PHRASE}
                                        required
                                        value={formData.confirmResetText}
                                        onChange={(e) => setFormData({ ...formData, confirmResetText: e.target.value })}
                                    />
                                </>
                            )}

                            {infoNote && (
                                <div className="p-3 bg-indigo-50 border border-indigo-200 rounded-xl flex items-start gap-2">
                                    <CheckCircle2 size={15} className="text-indigo-700 shrink-0 mt-0.5" />
                                    <p className="text-xs text-indigo-900 font-medium">{infoNote}</p>
                                </div>
                            )}

                            {error && (
                                <div className="p-3 bg-rose-100 border border-rose-300 rounded-xl">
                                    <p className="text-xs text-rose-800 font-mono text-center font-semibold">{error}</p>
                                </div>
                            )}

                            {success && (
                                <div className="p-3 bg-emerald-100 border border-emerald-300 rounded-xl">
                                    <p className="text-xs text-emerald-800 font-mono text-center font-semibold">{success}</p>
                                </div>
                            )}

                            <button
                                type="submit"
                                className="w-full h-11 text-sm font-semibold bg-rose-600 hover:bg-rose-700 disabled:opacity-45 text-white rounded-full shadow-md transition-all active:scale-95 flex items-center justify-center gap-2"
                                disabled={loading || !otpSent || !isConfirmResetReady}
                            >
                                {loading ? (
                                    <><Loader2 size={16} className="animate-spin" /> Resetting Vault...</>
                                ) : (
                                    'Verify Code & Reset Vault'
                                )}
                            </button>
                        </form>
                    )}
                </div>

                <div className="text-center">
                    <Link
                        href="/login"
                        className="inline-flex items-center gap-2 text-xs text-[#192837]/70 hover:text-[#192837] font-semibold transition-colors"
                    >
                        <ArrowLeft size={14} />
                        Back to Vault Login
                    </Link>
                </div>
            </motion.div>

            {/* Mandatory New Recovery Kit after Vault Reset */}
            <RecoveryKitModal
                isOpen={Boolean(newKitAfterReset)}
                email={formData.email}
                recoveryKey={newKitAfterReset || ''}
                title="Save Your New Recovery Kit"
                description="Your vault has been reset cleanly. Download this new Emergency Recovery Kit right now so you never lose access to your passwords again."
                ctaLabel="Proceed to My Vault"
                onComplete={() => router.push('/dashboard')}
            />
        </div>
    );
}

export default function ForgotPassword() {
    return (
        <Suspense
            fallback={
                <div className="min-h-screen bg-white text-[#192837] flex items-center justify-center">
                    <Loader2 size={24} className="animate-spin text-[#7342E2]" />
                </div>
            }
        >
            <ForgotPasswordInner />
        </Suspense>
    );
}
