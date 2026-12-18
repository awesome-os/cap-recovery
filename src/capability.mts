#!/usr/bin/env node
/**
 * @file src/capability.mts
 * @description Native Capability entrypoint (`io.github.awesome-os.cap-recovery`)
 * providing crash bundle diagnostics, UEFI Secure Boot PK/KEK/db enrollment planning,
 * OCI-CAS SHA-256 integrity verification, and emergency boot rollback.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  inspectCrashBundle,
  planBootRollback,
  planSecureBootEnrollment,
  verifyCasIntegrity,
  type BootRollbackRequest,
  type CasBlobEntry,
  type CrashBundleInput,
  type SecureBootPlanInput,
} from './index.mts';

const here = dirname(fileURLToPath(import.meta.url));
export const capabilityManifest = JSON.parse(
  readFileSync(join(here, '..', 'manifest.json'), 'utf8'),
) as Record<string, unknown>;

export interface RecoveryCapabilityOptions {
  defaultKeyDir?: string;
  defaultBootloaderEntryDir?: string;
}

export function createRecoveryCapability(options?: RecoveryCapabilityOptions) {
  return {
    'recovery.inspectCrash': (input: CrashBundleInput) => inspectCrashBundle(input),

    'recovery.planSecureBoot': (input: SecureBootPlanInput) =>
      planSecureBootEnrollment({
        ...input,
        keyDir: input.keyDir || options?.defaultKeyDir || '/var/lib/sbctl/keys',
      }),

    'recovery.verifyCas': (blobs: readonly CasBlobEntry[]) => verifyCasIntegrity(blobs),

    'recovery.rollbackBoot': (request: BootRollbackRequest) =>
      planBootRollback({
        ...request,
        bootloaderEntryDir:
          request.bootloaderEntryDir ?? options?.defaultBootloaderEntryDir,
      }),
  };
}

// Standalone smoke demo when executed directly
if (import.meta.url === `file:///${process.argv[1]?.replace(/\\/g, '/')}`) {
  const cap = createRecoveryCapability();
  const crash = cap['recovery.inspectCrash']({
    generation: 'gen-0004-b-deadbeef',
    previousGeneration: 'gen-0003-a-cafebabe',
    ugdfHeaderMagic: 'UGDF',
    kernelPanicLine: 'Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)',
  });
  const sbPlan = cap['recovery.planSecureBoot']({
    efiBinaries: ['/boot/EFI/BOOT/BOOTX64.EFI', '/boot/EFI/BOOT/BOOTAA64.EFI', '/boot/vmlinuz-linux'],
    keyDir: '/var/lib/sbctl/keys',
  });
  console.log(
    JSON.stringify(
      {
        capability: capabilityManifest.id,
        version: capabilityManifest.version,
        crashCategory: crash.category,
        recommendRollback: crash.recommendRollback,
        secureBootTargets: sbPlan.binariesToSign.length,
        readyForEnforcement: sbPlan.readyForEnforcement,
      },
      null,
      2,
    ),
  );
}
