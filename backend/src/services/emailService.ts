/**
 * Email Delivery Service for Alyra Lock
 *
 * Transport priority:
 * 1. SMTP via Nodemailer (SMTP_USER + SMTP_PASS; works free with Gmail App Passwords, Brevo, Zoho, etc.)
 * 2. Resend REST API (RESEND_API_KEY + verified EMAIL_FROM domain)
 * 3. Dev Console Fallback (strictly when NODE_ENV !== 'production')
 */

import nodemailer, { type Transporter } from 'nodemailer';

export interface EmailSendResult {
    sent: boolean;
    provider?: 'smtp' | 'resend' | 'dev_console';
    devFallback?: boolean;
    error?: string;
}

const isProduction = () => process.env.NODE_ENV === 'production';

let cachedTransporter: Transporter | null = null;
let cachedTransporterKey: string | null = null;

export function escapeHtml(raw: string): string {
    return String(raw)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function getSmtpConfig() {
    const user = process.env.SMTP_USER?.trim();
    const pass = process.env.SMTP_PASS?.trim();
    if (!user || !pass) return null;

    const host = process.env.SMTP_HOST?.trim() || 'smtp.gmail.com';
    const port = Number(process.env.SMTP_PORT || 465);
    const secure = process.env.SMTP_SECURE
        ? process.env.SMTP_SECURE.toLowerCase() === 'true'
        : port === 465;

    return { host, port, secure, user, pass };
}

function getSmtpTransporter(cfg: NonNullable<ReturnType<typeof getSmtpConfig>>): Transporter {
    const cacheKey = `${cfg.host}:${cfg.port}:${cfg.secure}:${cfg.user}`;
    if (cachedTransporter && cachedTransporterKey === cacheKey) {
        return cachedTransporter;
    }

    cachedTransporter = nodemailer.createTransport({
        host: cfg.host,
        port: cfg.port,
        secure: cfg.secure,
        auth: {
            user: cfg.user,
            pass: cfg.pass,
        },
        connectionTimeout: 10000,
        greetingTimeout: 10000,
        socketTimeout: 15000,
    });
    cachedTransporterKey = cacheKey;
    return cachedTransporter;
}

async function sendEmail(params: {
    to: string;
    subject: string;
    text: string;
    html: string;
    devLogValue?: string;
}): Promise<EmailSendResult> {
    const smtpCfg = getSmtpConfig();
    const resendApiKey = process.env.RESEND_API_KEY?.trim();

    // 1. Primary: SMTP via Nodemailer (works for any recipient inbox on free tier)
    if (smtpCfg) {
        const fromEmail = process.env.EMAIL_FROM?.trim() || `Alyra Lock Security <${smtpCfg.user}>`;
        try {
            const transporter = getSmtpTransporter(smtpCfg);
            await transporter.sendMail({
                from: fromEmail,
                to: params.to,
                subject: params.subject,
                text: params.text,
                html: params.html,
            });
            return { sent: true, provider: 'smtp' };
        } catch (err) {
            console.error('[EmailService] SMTP error:', err);
            // Fall through to Resend if configured, otherwise return friendly error
            if (!resendApiKey) {
                return {
                    sent: false,
                    error: 'Failed to send verification email via SMTP. Check server SMTP configuration and try again.',
                };
            }
        }
    }

    // 2. Secondary: Resend REST API
    if (resendApiKey) {
        const fromEmail = process.env.EMAIL_FROM?.trim() || 'Alyra Lock Security <onboarding@resend.dev>';
        try {
            const response = await fetch('https://api.resend.com/emails', {
                method: 'POST',
                headers: {
                    Authorization: `Bearer ${resendApiKey}`,
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    from: fromEmail,
                    to: [params.to],
                    subject: params.subject,
                    text: params.text,
                    html: params.html,
                }),
            });

            if (!response.ok) {
                const body = await response.text().catch(() => '');
                console.error('[EmailService] Resend error:', response.status, body);
                return { sent: false, error: 'Failed to send verification email. Please try again later.' };
            }

            return { sent: true, provider: 'resend' };
        } catch (err) {
            console.error('[EmailService] Network error sending email:', err);
            return { sent: false, error: 'Email service temporarily unreachable.' };
        }
    }

    // 3. Development-only console fallback (never enabled in production)
    if (!isProduction()) {
        console.log('\n============================================================');
        console.log(`[EmailService DEV FALLBACK] To: ${params.to}`);
        console.log(`Subject: ${params.subject}`);
        if (params.devLogValue) {
            console.log(`Code/Hint: ${params.devLogValue}`);
        } else {
            console.log(params.text);
        }
        console.log('============================================================\n');
        return { sent: true, provider: 'dev_console', devFallback: true };
    }

    return {
        sent: false,
        error: 'Email verification service is not configured on the server yet. Set SMTP_USER/SMTP_PASS (or RESEND_API_KEY) to enable Email OTP.',
    };
}

export async function sendResetOtpEmail(to: string, otp: string): Promise<EmailSendResult> {
    const safeOtp = escapeHtml(otp);
    const subject = 'Alyra Lock — Your Vault Reset Verification Code';
    const text = [
        'You requested to reset your Alyra Lock vault.',
        '',
        `Your 6-digit verification code is: ${otp}`,
        '',
        'This code expires in 10 minutes.',
        'WARNING: Resetting your vault without your Emergency Recovery Kit permanently wipes old encrypted passwords.',
        '',
        'If you did not request this, you can safely ignore this email — your vault stays locked and safe.',
    ].join('\n');

    const html = `
        <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 480px; margin: 0 auto; padding: 24px; color: #192837;">
            <h2 style="margin-bottom: 8px;">Alyra Lock Verification Code</h2>
            <p style="font-size: 14px; color: #475569;">Use this 6-digit code to verify your email and reset your vault:</p>
            <div style="background: #F2F2EE; border: 1px solid #d4d4d0; border-radius: 12px; padding: 18px; text-align: center; font-size: 32px; font-weight: 700; letter-spacing: 8px; margin: 20px 0;">
                ${safeOtp}
            </div>
            <p style="font-size: 12px; color: #64748b;">This code expires in <strong>10 minutes</strong>.</p>
            <p style="font-size: 12px; color: #b91c1c; background: #fee2e2; padding: 10px 12px; border-radius: 8px;">
                Warning: Resetting your vault without your Emergency Recovery Kit permanently deletes old encrypted vault items.
            </p>
            <p style="font-size: 12px; color: #94a3b8; margin-top: 20px;">If you did not request this, ignore this email — your vault remains locked and safe.</p>
        </div>
    `;

    return sendEmail({ to, subject, text, html, devLogValue: otp });
}

export async function sendPasswordHintEmail(to: string, hint: string): Promise<EmailSendResult> {
    const safeHintText = String(hint).trim();
    const safeHintHtml = escapeHtml(safeHintText);
    const subject = 'Alyra Lock — Your Master Password Hint';
    const text = [
        'Someone requested your Alyra Lock Master Password hint.',
        '',
        `Your hint: ${safeHintText}`,
        '',
        'If this was not you, no action is needed — your vault remains protected.',
    ].join('\n');

    const html = `
        <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; max-width: 480px; margin: 0 auto; padding: 24px; color: #192837;">
            <h2 style="margin-bottom: 8px;">Your Master Password Hint</h2>
            <p style="font-size: 14px; color: #475569;">Here is the hint you saved when setting up Alyra Lock:</p>
            <div style="background: #F2F2EE; border: 1px solid #d4d4d0; border-radius: 12px; padding: 16px; font-size: 15px; font-weight: 600; margin: 16px 0;">
                ${safeHintHtml}
            </div>
            <p style="font-size: 12px; color: #94a3b8;">Remember: Alyra Lock never stores your actual Master Password.</p>
        </div>
    `;

    return sendEmail({ to, subject, text, html, devLogValue: safeHintText });
}
