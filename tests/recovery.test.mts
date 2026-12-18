/**
 * @file tests/recovery.test.mts
 * @description Verifies crash bundle diagnosis, UEFI Secure Boot PK/KEK/db
 * enrollment planning, OCI-CAS SHA-256 integrity verification (including
 * tampered blob detection), emergency boot rollback, capability wiring, and
 * SemVer-Triplet `prebuilt/manifest` consistency.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  inspectCrashBundle,
  planBootRollback,
  planSecureBootEnrollment,
  verifyCasIntegrity,
} from '../src/index.mts';
import { capabilityManifest, createRecoveryCapability } from '../src/capability.mts';

const rootDir = join(dirname(fileURLToPath(import.meta.url)), '..');
const SEMVER_TRIPLET_RE = /^0\.0\.0-t[0-9a-f]{8}\.[0-9a-f]{8}\.[0-9a-f]{8}\.0$/;

function sha256(content: string | Uint8Array): string {
  return `sha256:${createHash('sha256').update(content).digest('hex')}`;
}

describe('Crash bundle diagnosis (inspectCrashBundle)', () => {
  it('diagnoses kernel panic with kdump expectation and recommends rollback', () => {
    const diag = inspectCrashBundle({
      generation: 'gen-0005-b-11223344',
      previousGeneration: 'gen-0004-a-00112233',
      ugdfHeaderMagic: 'UGDF',
      kernelPanicLine: 'Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000009',
      vmcorePath: '/var/crash/2027-01-01/vmcore',
    });

    assert.equal(diag.category, 'kernel-panic');
    assert.equal(diag.severity, 'critical');
    assert.equal(diag.ugdfValid, true);
    assert.equal(diag.hasKernelPanic, true);
    assert.equal(diag.kdumpExpected, true);
    assert.equal(diag.recommendRollback, true);
    assert.equal(diag.vmcorePath, '/var/crash/2027-01-01/vmcore');
    assert.match(diag.fingerprint, /^[0-9a-f]{16}$/);
  });

  it('diagnoses corrupt UGDF header magic as compositor-ugdf fault', () => {
    const diag = inspectCrashBundle({
      generation: 'gen-0006-a-aabbccdd',
      ugdfHeaderMagic: 'CORRUPT!',
    });

    assert.equal(diag.category, 'compositor-ugdf');
    assert.equal(diag.severity, 'high');
    assert.equal(diag.ugdfValid, false);
    assert.equal(diag.hasKernelPanic, false);
    assert.equal(diag.recommendRollback, true);
    assert.ok(diag.findings.some((f) => f.includes('Invalid UGDF framebuffer header magic')));
  });

  it('diagnoses VFS root mount failure as storage-root critical fault', () => {
    const diag = inspectCrashBundle({
      generation: 'gen-0007-b-55667788',
      kernelPanicLine: 'Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)',
    });

    assert.equal(diag.category, 'storage-root');
    assert.equal(diag.severity, 'critical');
    assert.equal(diag.recommendRollback, true);
    assert.equal(diag.ugdfValid, null);
  });

  it('reports healthy bundle when UGDF magic is valid and no panic is present', () => {
    const diag = inspectCrashBundle({
      generation: 'gen-0008-a-99887766',
      ugdfHeaderMagic: 'UGDF0001',
    });

    assert.equal(diag.category, 'healthy');
    assert.equal(diag.severity, 'info');
    assert.equal(diag.ugdfValid, true);
    assert.equal(diag.recommendRollback, false);
  });
});

describe('UEFI Secure Boot enrollment planner (planSecureBootEnrollment)', () => {
  it('plans PK/KEK/db key hierarchy and signing for BOOTX64.EFI, BOOTAA64.EFI, and vmlinuz-linux', () => {
    const plan = planSecureBootEnrollment({
      efiBinaries: [
        '/boot/EFI/BOOT/BOOTX64.EFI',
        '/boot/EFI/BOOT/BOOTAA64.EFI',
        '/boot/vmlinuz-linux',
      ],
      keyDir: '/var/lib/sbctl/keys',
    });

    assert.equal(plan.keyDir, '/var/lib/sbctl/keys');
    assert.equal(plan.includeMicrosoftKeys, true);
    assert.equal(plan.readyForEnforcement, true);
    assert.deepEqual(
      plan.keys.map((k) => k.role),
      ['PK', 'KEK', 'db'],
    );
    assert.equal(plan.keys[0]?.privateKeyPath, '/var/lib/sbctl/keys/PK/PK.key');
    assert.equal(plan.keys[1]?.certificatePath, '/var/lib/sbctl/keys/KEK/KEK.pem');
    assert.equal(plan.keys[2]?.privateKeyPath, '/var/lib/sbctl/keys/db/db.key');

    assert.equal(plan.binariesToSign.length, 3);
    assert.equal(plan.binariesToSign[0]?.arch, 'x86_64');
    assert.equal(plan.binariesToSign[1]?.arch, 'aarch64');
    assert.equal(plan.binariesToSign[2]?.arch, 'kernel-efi-stub');
    assert.ok(plan.commands.some((cmd) => cmd.includes('sbctl create-keys')));
    assert.ok(plan.commands.some((cmd) => cmd.includes('sbctl enroll-keys')));
    assert.ok(plan.commands.some((cmd) => cmd.includes('BOOTX64.EFI')));
    assert.ok(plan.commands.some((cmd) => cmd.includes('BOOTAA64.EFI')));
    assert.ok(plan.commands.some((cmd) => cmd.includes('vmlinuz-linux')));
    assert.equal(plan.commands[plan.commands.length - 1], 'sbctl verify');
  });
});

describe('OCI-CAS SHA-256 integrity verifier (verifyCasIntegrity)', () => {
  it('passes when all CAS blob digests match their SHA-256 hashes', () => {
    const payloadA = Buffer.from('awesome-os-capability-blob-a');
    const payloadB = 'awesome-os-capability-blob-b';

    const report = verifyCasIntegrity([
      {
        digest: sha256(payloadA),
        content: payloadA,
        capabilityId: 'io.github.awesome-os.ttfx-bootloader',
        path: 'blobs/sha256/a',
      },
      {
        digest: sha256(payloadB).replace(/^sha256:/, ''),
        content: payloadB,
        capabilityId: 'io.github.awesome-os.cap-recovery',
        path: 'blobs/sha256/b',
      },
    ]);

    assert.equal(report.ok, true);
    assert.equal(report.checkedCount, 2);
    assert.equal(report.validCount, 2);
    assert.equal(report.corruptCount, 0);
    assert.equal(report.corruptEntries.length, 0);
  });

  it('detects tampered blobs and malformed digests accurately', () => {
    const original = Buffer.from('trusted-kernel-image');
    const tampered = Buffer.from('tampered-kernel-image');

    const report = verifyCasIntegrity([
      {
        digest: sha256(original),
        content: original,
        path: 'blobs/sha256/good',
      },
      {
        digest: sha256(original),
        content: tampered,
        capabilityId: 'io.github.awesome-os.kernel-linux',
        path: 'blobs/sha256/tampered',
      },
      {
        digest: 'sha256:not-a-valid-hex-digest',
        content: 'arbitrary',
        path: 'blobs/sha256/malformed',
      },
    ]);

    assert.equal(report.ok, false);
    assert.equal(report.checkedCount, 3);
    assert.equal(report.validCount, 1);
    assert.equal(report.corruptCount, 2);
    assert.equal(report.corruptEntries[0]?.reason, 'digest-mismatch');
    assert.equal(report.corruptEntries[0]?.capabilityId, 'io.github.awesome-os.kernel-linux');
    assert.equal(report.corruptEntries[0]?.actualDigest, sha256(tampered));
    assert.equal(report.corruptEntries[1]?.reason, 'malformed-digest');
  });
});

describe('Boot rollback & capability entrypoint (createRecoveryCapability)', () => {
  it('plans atomic boot rollback and rejects identical generations', () => {
    const rb = planBootRollback({
      failedGeneration: 'gen-0005-b-11223344',
      fallbackGeneration: 'gen-0004-a-00112233',
      reason: 'Kernel panic during early boot',
    });

    assert.equal(rb.ok, true);
    assert.equal(rb.activeGeneration, 'gen-0004-a-00112233');
    assert.equal(rb.failedGeneration, 'gen-0005-b-11223344');
    assert.equal(rb.markedUnbootable, true);
    assert.match(rb.auditDigest, /^sha256:[0-9a-f]{64}$/);
    assert.ok(rb.steps.length >= 3);

    assert.throws(
      () =>
        planBootRollback({
          failedGeneration: 'gen-0004-a-00112233',
          fallbackGeneration: 'gen-0004-a-00112233',
        }),
      /must differ/,
    );
  });

  it('wires all four declared capability methods through createRecoveryCapability()', () => {
    const cap = createRecoveryCapability();

    const crash = cap['recovery.inspectCrash']({
      generation: 'gen-0002-b-deadbeef',
      ugdfHeaderMagic: 'UGDF',
    });
    assert.equal(crash.category, 'healthy');

    const sb = cap['recovery.planSecureBoot']({
      efiBinaries: ['BOOTX64.EFI', 'BOOTAA64.EFI', 'vmlinuz-linux'],
      keyDir: '/etc/awesome-os/sb-keys',
    });
    assert.equal(sb.readyForEnforcement, true);

    const blob = 'cas-payload';
    const cas = cap['recovery.verifyCas']([{ digest: sha256(blob), content: blob }]);
    assert.equal(cas.ok, true);

    const rb = cap['recovery.rollbackBoot']({
      failedGeneration: 'gen-0002-b-deadbeef',
      fallbackGeneration: 'gen-0001-a-cafebabe',
    });
    assert.equal(rb.activeGeneration, 'gen-0001-a-cafebabe');
  });
});

describe('SemVer-Triplet manifest & prebuilt/manifest', () => {
  it('validates manifest.json and prebuilt/manifest consistency', () => {
    const manifest = JSON.parse(readFileSync(join(rootDir, 'manifest.json'), 'utf8')) as {
      id: string;
      license: string;
      version: string;
      kinds: string[];
      isolation: string;
      osCaps: string[];
      provides: string[];
      prebuilt: string;
      triplet: { abi: string; signature: string; impl: string };
    };

    assert.equal(capabilityManifest.id, 'io.github.awesome-os.cap-recovery');
    assert.equal(manifest.id, 'io.github.awesome-os.cap-recovery');
    assert.equal(manifest.license, 'Apache-2.0');
    assert.deepEqual(manifest.kinds, ['bootloader', 'service']);
    assert.equal(manifest.isolation, 'section');
    assert.deepEqual(manifest.osCaps, ['PROACTOR_NATIVE_IO', 'OUTPUTS']);
    assert.deepEqual(manifest.provides, [
      'recovery.inspectCrash',
      'recovery.planSecureBoot',
      'recovery.verifyCas',
      'recovery.rollbackBoot',
    ]);
    assert.equal(manifest.prebuilt, 'prebuilt/manifest');
    assert.match(manifest.version, SEMVER_TRIPLET_RE);

    const prebuiltPath = join(rootDir, 'prebuilt', 'manifest');
    assert.ok(existsSync(prebuiltPath), 'prebuilt/manifest must exist');
    const prebuiltRaw = readFileSync(prebuiltPath, 'utf8');
    const entries = Object.fromEntries(
      prebuiltRaw
        .split(/\r?\n/)
        .filter((line) => line && !line.startsWith('#') && line.includes('='))
        .map((line) => {
          const idx = line.indexOf('=');
          return [line.slice(0, idx), line.slice(idx + 1)];
        }),
    );

    assert.equal(entries.version, manifest.version);
    assert.equal(entries.abi, manifest.triplet.abi);
    assert.equal(entries.signature, manifest.triplet.signature);
    assert.equal(entries.impl, manifest.triplet.impl);
    assert.match(entries.linux_x86_64 ?? '', /^[0-9a-f]{64}$/);
    assert.match(entries.win32_x86_64 ?? '', /^[0-9a-f]{64}$/);
  });
});
