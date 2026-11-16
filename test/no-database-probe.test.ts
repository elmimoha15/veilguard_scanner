import { describe, it, expect } from 'vitest';
import { runScan, rules } from '../src/index.js';
import { helpers } from '../src/engine/helpers.js';
import type { ScanContext } from '../src/types.js';

/**
 * The free scan only checks what the site publicly serves. Even when the page
 * ships a Supabase URL + public key (or Firebase config), a URL scan must never
 * send a request to the database.
 */
describe('URL scan never touches a database', () => {
  function ctxRecording() {
    const calls: string[] = [];
    const ctx: ScanContext = {
      target: { type: 'url', value: 'https://shop.example.test' },
      http: { baseUrl: 'https://shop.example.test', reachable: true, homepageHtml: '<html></html>', headers: {}, jsBundles: [], cookies: [] },
      discovered: {
        supabaseUrl: 'https://abcdefghijklmnopqrst.supabase.co',
        supabaseAnonKey: 'sb_publishable_AbCdEf0123456789xyzXYZ',
        firebaseConfig: { apiKey: 'AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q', projectId: 'shop-1a2b' },
      },
      helpers: {
        ...helpers,
        httpGet: async (url) => {
          calls.push(url);
          return { status: 404, headers: {}, body: '' };
        },
      },
    };
    return { ctx, calls };
  }
  const isDatabase = (u: string) => /supabase\.co|\/rest\/v1\/|firestore\.googleapis\.com|firebaseio\.com/i.test(u);

  it('makes no database requests by default', async () => {
    const { ctx, calls } = ctxRecording();
    await runScan(ctx, { skipEngines: true });
    expect(calls.length).toBeGreaterThan(0); // the site itself was checked
    expect(calls.filter(isDatabase)).toEqual([]);
  });

  it('the live table probe is marked as a database probe and only runs when explicitly allowed', async () => {
    expect(rules.filter((r) => r.probesLiveDatabase).map((r) => r.id)).toEqual(['DATABASE_SUPABASE_RLS_OPEN_LIVE']);
    const { ctx, calls } = ctxRecording();
    await runScan(ctx, { skipEngines: true, allowLiveDatabaseProbes: true });
    expect(calls.some(isDatabase)).toBe(true);
  });
});
