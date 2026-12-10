import nodemailer, { type Transporter } from 'nodemailer';

export interface PasswordResetOtpEmailParams {
  to: string;
  recipientName: string;
  otpCode: string;
  expiresInMinutes: number;
}

export interface ResolvedEmailConfig {
  provider: 'gmail' | 'smtp';
  host: string;
  port: number;
  secure: boolean;
  user: string;
  pass: string;
  from: string;
}

const GMAIL_APP_PASSWORD_SPACED_RE = /^[a-zA-Z]{4}(?:\s+[a-zA-Z]{4}){3}$/;

let testTransportOverride: Transporter | null = null;

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function cleanEnv(value: string | undefined): string {
  if (!value) return '';
  return value.trim().replace(/^["']|["']$/g, '').trim();
}

export function resolveEmailConfig(): ResolvedEmailConfig | null {
  // Primary: Gmail SMTP using a Gmail address + Google App Password
  const gmailUser = cleanEnv(process.env.GMAIL_USER);
  const gmailAppPasswordRaw = cleanEnv(process.env.GMAIL_APP_PASSWORD);
  if (gmailUser && gmailAppPasswordRaw) {
    // Google displays 16-character App Passwords in 4-character groups separated by spaces
    const normalizedPass = gmailAppPasswordRaw.replace(/\s+/g, '');
    const from =
      cleanEnv(process.env.GMAIL_FROM) ||
      cleanEnv(process.env.SMTP_FROM) ||
      `TrustVault <${gmailUser}>`;
    return {
      provider: 'gmail',
      host: 'smtp.gmail.com',
      port: 465,
      secure: true,
      user: gmailUser,
      pass: normalizedPass,
      from,
    };
  }

  // Fallback: Generic SMTP (also works with SMTP_HOST="smtp.gmail.com")
  const host = process.env.SMTP_HOST?.trim() || '';
  const user = process.env.SMTP_USER?.trim() || '';
  const rawPass = process.env.SMTP_PASS?.trim() || '';

  if (!host || !user || !rawPass) {
    return null;
  }

  const isGmailHost = host.toLowerCase() === 'smtp.gmail.com';
  const pass =
    isGmailHost && GMAIL_APP_PASSWORD_SPACED_RE.test(rawPass)
      ? rawPass.replace(/\s+/g, '')
      : rawPass;

  const parsedPort = Number.parseInt(
    process.env.SMTP_PORT || (isGmailHost ? '465' : '587'),
    10
  );
  const port = Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : 587;
  const secureEnv = process.env.SMTP_SECURE?.trim().toLowerCase();
  const secure = secureEnv === 'true' || (secureEnv !== 'false' && port === 465);
  const from = process.env.SMTP_FROM?.trim() || `TrustVault <${user}>`;

  return {
    provider: isGmailHost ? 'gmail' : 'smtp',
    host,
    port,
    secure,
    user,
    pass,
    from,
  };
}

/**
 * Allows automated tests to inject a real Nodemailer transporter (such as
 * jsonTransport or a failing transport) without relying on external SMTP servers.
 */
export function setEmailTransportForTesting(transport: Transporter | null): void {
  testTransportOverride = transport;
}

export function isEmailServiceConfigured(): boolean {
  return Boolean(testTransportOverride || resolveEmailConfig());
}

/**
 * Sends a single-use, time-limited 6-digit OTP verification code via Gmail/SMTP.
 * Never includes a password reset link.
 */
export async function sendPasswordResetOtpEmail(
  params: PasswordResetOtpEmailParams
): Promise<void> {
  const config = resolveEmailConfig();

  if (!testTransportOverride && !config) {
    throw new Error('Gmail OTP email delivery is not configured.');
  }

  const transporter: Transporter =
    testTransportOverride ||
    nodemailer.createTransport({
      host: config!.host,
      port: config!.port,
      secure: config!.secure,
      auth: {
        user: config!.user,
        pass: config!.pass,
      },
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 15_000,
    });

  const fromAddress =
    config?.from ||
    process.env.GMAIL_FROM?.trim() ||
    process.env.SMTP_FROM?.trim() ||
    'TrustVault <no-reply@trustvault.local>';

  const safeName = escapeHtml(params.recipientName || 'there');
  const safeOtp = escapeHtml(params.otpCode);
  const minutes = params.expiresInMinutes;

  const text = [
    `Hello ${params.recipientName || 'there'},`,
    '',
    'We received a request to reset the password for your TrustVault account.',
    'Enter the following 6-digit verification code on the Forgot Password page:',
    '',
    params.otpCode,
    '',
    `This verification code expires in ${minutes} minutes and can only be used once.`,
    'Do not share this code with anyone. If you did not request a password reset, you can safely ignore this email.',
    '',
    'TrustVault Secure Document Sharing System',
  ].join('\n');

  const html = `
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 560px; margin: 0 auto; color: #0f172a; line-height: 1.6;">
      <div style="background: #0B1528; color: #ffffff; padding: 20px 24px; border-radius: 10px 10px 0 0;">
        <strong style="font-size: 18px; letter-spacing: -0.01em;">TrustVault</strong>
      </div>
      <div style="border: 1px solid #e2e8f0; border-top: none; padding: 28px 24px; border-radius: 0 0 10px 10px; background: #ffffff;">
        <h2 style="margin: 0 0 12px; font-size: 20px; color: #0f172a;">Password Reset Verification Code</h2>
        <p style="margin: 0 0 16px; color: #334155;">Hello ${safeName},</p>
        <p style="margin: 0 0 20px; color: #334155;">
          We received a request to reset the password for your TrustVault account. Enter this verification code on the Forgot Password page to continue:
        </p>
        <div style="margin: 0 0 24px; padding: 16px 20px; background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; text-align: center;">
          <span style="font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 30px; font-weight: 700; letter-spacing: 0.35em; color: #0f172a;">
            ${safeOtp}
          </span>
        </div>
        <p style="margin: 0 0 12px; font-size: 13px; color: #475569;">
          This code expires in ${minutes} minutes and can only be used once. All existing sessions will be signed out after your password is updated.
        </p>
        <hr style="border: none; border-top: 1px solid #e2e8f0; margin: 20px 0;" />
        <p style="margin: 0; font-size: 12px; color: #64748b;">
          If you did not request a password reset, you can safely ignore this message. Your password will remain unchanged.
        </p>
      </div>
    </div>
  `.trim();

  await transporter.sendMail({
    from: fromAddress,
    to: params.to,
    subject: 'Your TrustVault password reset verification code',
    text,
    html,
  });
}
