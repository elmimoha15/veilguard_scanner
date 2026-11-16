import type { Rule, Finding, ScanContext } from '../../types.js';
import { forEachFile, isSourceFile } from '../_shared.js';
import { classifyFile } from '../../engine/file-context.js';

/**
 * Read-based "paywall skip" checks from code and config (no requests to the app):
 *  - PAYWALL_NO_WEBHOOK: the app opens a checkout, but no server webhook ever
 *    confirms the payment, so paid status must be coming from the browser.
 *  - PAYWALL_CLIENT_SETS_PAID: code that runs in the browser writes a paid
 *    status (plan, credits, isPro…) straight to the database, so anyone can do
 *    the same from the browser console without paying.
 */

const CHECKOUT = /checkout\.sessions\.create|createCheckoutSession|checkouts\.create|createCheckout\s*\(|lemonsqueezy|lemonSqueezy|paymentLinks\.create|paddle\.Checkout|createPaymentIntent|paymentIntents\.create/;
const WEBHOOK = /webhook|constructEvent|validateEvent|verifyWebhook|Webhook\(/i;

const SERVER_PATH = /(^|\/)(pages|app)\/api\/|(^|\/)route\.[cm]?[jt]s$|(^|\/)supabase\/functions\/|(^|\/)(functions|server|api|netlify\/functions|lambda)\//;
const PAID_VALUE = String.raw`(?:true|['"\`](?:pro|premium|paid|plus|business|active|unlimited|enterprise)['"\`]|\w+\s*\+\s*\d+|\d{2,})`;
const PAID_KEY = String.raw`(?:is_paid|isPaid|has_paid|hasPaid|is_pro|isPro|is_premium|isPremium|premium|plan|tier|subscription_status|subscriptionStatus|credits|creditBalance|credit_balance)`;
const CLIENT_WRITE = new RegExp(
  String.raw`(?:\.(?:update|upsert|insert)\(|(?:setDoc|updateDoc|addDoc)\([^;]*?,)\s*\{[^}]*?\b${PAID_KEY}\s*:\s*${PAID_VALUE}`,
  's',
);

const shipping = (p: string) => classifyFile(p) === 'source' || classifyFile(p) === 'unknown';

export const paywallNoWebhook: Rule = {
  id: 'PAYWALL_NO_WEBHOOK',
  category: 'business_logic',
  mode: 'whitebox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    let checkout: { path: string; line: number } | null = null;
    let webhook = false;
    forEachFile(ctx, (p) => isSourceFile(p) && shipping(p), (path, src) => {
      if (WEBHOOK.test(path) || WEBHOOK.test(src)) webhook = true;
      if (!checkout) {
        const m = CHECKOUT.exec(src);
        if (m) checkout = { path, line: src.slice(0, m.index).split('\n').length };
      }
    });
    if (!checkout || webhook) return [];
    const at = checkout as { path: string; line: number };
    return [{
      ruleId: 'PAYWALL_NO_WEBHOOK',
      category: 'business_logic',
      severity: 'high',
      cwe: 'CWE-345',
      owasp: 'A04:2021',
      title: 'Payments are taken, but nothing on your server confirms them',
      whyItMatters: 'Your app opens a checkout, but there is no payment webhook. That usually means the app trusts the browser to say "payment succeeded", which anyone can fake to unlock paid features for free.',
      evidence: 'checkout created; no webhook handler found in the code',
      location: { file: at.path, line: at.line },
      fix: 'Add a server webhook for your payment provider, verify its signature, and set paid status there and only there.',
      fixPrompt: 'Add a server-side webhook endpoint for the payment provider. Verify the webhook signature with the provider\'s library, and only there mark the user as paid (plan, credits). Remove any code that sets paid status from the browser or the success page. Change nothing else.',
      confidence: 'medium',
      verifyHint: 'If payments are confirmed by a webhook that lives in another repo or service, this is fine.',
      mode: 'whitebox',
      source: 'native',
    }];
  },
};

export const paywallClientSetsPaid: Rule = {
  id: 'PAYWALL_CLIENT_SETS_PAID',
  category: 'business_logic',
  mode: 'whitebox',
  async run(ctx: ScanContext): Promise<Finding[]> {
    const out: Finding[] = [];
    forEachFile(ctx, (p) => isSourceFile(p) && shipping(p) && !SERVER_PATH.test(p), (path, src) => {
      if (/['"]use server['"]/.test(src) || /SERVICE_ROLE|service_role|firebase-admin/.test(src)) return;
      const m = CLIENT_WRITE.exec(src);
      if (!m) return;
      out.push({
        ruleId: 'PAYWALL_CLIENT_SETS_PAID',
        category: 'business_logic',
        severity: 'high',
        cwe: 'CWE-602',
        owasp: 'A04:2021',
        title: 'The browser sets paid status itself',
        whyItMatters: 'Code that runs in the visitor\'s browser writes a paid status (like plan, credits or isPro) to the database. Anyone can run the same write from their browser console and unlock paid features without paying.',
        evidence: m[0].replace(/\s+/g, ' ').slice(0, 120),
        location: { file: path, line: src.slice(0, m.index).split('\n').length },
        fix: 'Remove this write from the browser. Set paid status only on your server, in the payment webhook after verifying its signature, and block users from changing those fields in your database rules.',
        fixPrompt: 'Remove the code that sets paid status (plan, credits, isPro or similar) from the browser. Set it only on the server inside the verified payment webhook, and make sure database rules stop users from changing those fields. Change nothing else.',
        confidence: 'medium',
        verifyHint: 'If this file only runs on your server (not in the browser), this is fine.',
        mode: 'whitebox',
        source: 'native',
      });
    });
    return out;
  },
};
