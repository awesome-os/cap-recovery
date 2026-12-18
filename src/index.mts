/**
 * @file src/index.mts
 * @description Core recovery, crash bundle diagnostics, UEFI Secure Boot
 * PK/KEK/db enrollment planning, OCI-CAS SHA-256 integrity verification, and
 * emergency boot rollback logic for `io.github.awesome-os.cap-recovery`.
 *
 * Adapts CachyOS `cachyos-recovery`, `cachyos-kdump-tools`, and `sbctl`
 * workflows into a zero-dependency native Node.js `.mts` capability.
 */
import { createHash } from 'node:crypto';

export const VALID_UGDF_MAGICS = ['UGDF', 'UGDF0001', '0x55474446'] as const;

export const DEFAULT_EFI_BINARIES = [
  'BOOTX64.EFI',
  'BOOTAA64.EFI',
  'vmlinuz-linux',
] as const;

export type CrashCategory =
  | 'kernel-panic'
  | 'storage-root'
  | 'compositor-ugdf'
  | 'boot-handoff'
  | 'healthy';

export type CrashSeverity = 'critical' | 'high' | 'medium' | 'info';

export interface CrashBundleInput {
  ugdfHeaderMagic?: string;
  kernelPanicLine?: string;
  generation: string;
  previousGeneration?: string;
  vmcorePath?: string;
  dmesgTail?: readonly string[];
}

export interface CrashDiagnosis {
  generation: string;
  previousGeneration: string | null;
  category: CrashCategory;
  severity: CrashSeverity;
  ugdfValid: boolean | null;
  hasKernelPanic: boolean;
  kdumpExpected: boolean;
  vmcorePath: string | null;
  recommendRollback: boolean;
  recommendedAction: string;
  findings: string[];
  fingerprint: string;
}

export type SecureBootKeyRole = 'PK' | 'KEK' | 'db';

export interface SecureBootKeyArtifact {
  role: SecureBootKeyRole;
  description: string;
  privateKeyPath: string;
  certificatePath: string;
  eslPath: string;
  authPath: string;
}

export type EfiBinaryArch = 'x86_64' | 'aarch64' | 'kernel-efi-stub' | 'generic';

export type EfiBinaryRole = 'uefi-bootloader' | 'linux-kernel' | 'efi-binary';

export interface EfiBinarySigningTarget {
  binary: string;
  basename: string;
  arch: EfiBinaryArch;
  role: EfiBinaryRole;
  signingKeyPath: string;
  signingCertPath: string;
  required: boolean;
}

export interface SecureBootEnrollmentStep {
  id: string;
  order: number;
  description: string;
  command: string;
}

export interface SecureBootPlanInput {
  efiBinaries: readonly string[];
  keyDir: string;
  includeMicrosoftKeys?: boolean;
}

export interface SecureBootEnrollmentPlan {
  keyDir: string;
  includeMicrosoftKeys: boolean;
  keys: SecureBootKeyArtifact[];
  binariesToSign: EfiBinarySigningTarget[];
  enrollmentSteps: SecureBootEnrollmentStep[];
  commands: string[];
  readyForEnforcement: boolean;
}

export interface CasBlobEntry {
  digest: string;
  content: Uint8Array | Buffer | string;
  path?: string;
  capabilityId?: string;
}

export interface CorruptCasEntry {
  index: number;
  path: string | null;
  capabilityId: string | null;
  expectedDigest: string;
  actualDigest: string;
  reason: 'digest-mismatch' | 'malformed-digest';
}

export interface CasIntegrityReport {
  ok: boolean;
  checkedCount: number;
  validCount: number;
  corruptCount: number;
  validDigests: string[];
  corruptEntries: CorruptCasEntry[];
  summary: string;
}

export interface BootRollbackRequest {
  failedGeneration: string;
  fallbackGeneration: string;
  reason?: string;
  markFailedUnbootable?: boolean;
  bootloaderEntryDir?: string;
}

export interface BootRollbackResult {
  ok: boolean;
  activeGeneration: string;
  failedGeneration: string;
  markedUnbootable: boolean;
  bootloaderEntryDir: string;
  reason: string;
  steps: string[];
  auditDigest: string;
}

function normalizePosixPath(input: string): string {
  const cleaned = input.replace(/\\/g, '/').replace(/\/+$/, '');
  return cleaned || '/';
}

function extractBasename(filePath: string): string {
  const normalized = filePath.replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('/');
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}

function isValidUgdfMagic(magic: string): boolean {
  const trimmed = magic.trim();
  return (VALID_UGDF_MAGICS as readonly string[]).includes(trimmed);
}

/**
 * Diagnoses an Awesome-OS boot, kernel panic, kdump, or UGDF compositor crash bundle.
 */
export function inspectCrashBundle(input: CrashBundleInput): CrashDiagnosis {
  if (!input.generation || !input.generation.trim()) {
    throw new Error('Crash bundle inspection requires a non-empty generation identifier.');
  }

  const generation = input.generation.trim();
  const previousGeneration = input.previousGeneration?.trim() || null;
  const panicLine = input.kernelPanicLine?.trim() ?? '';
  const dmesgText = [panicLine, ...(input.dmesgTail ?? [])].filter(Boolean).join('\n');
  const findings: string[] = [];

  let ugdfValid: boolean | null = null;
  if (input.ugdfHeaderMagic !== undefined) {
    ugdfValid = isValidUgdfMagic(input.ugdfHeaderMagic);
    if (ugdfValid) {
      findings.push(`UGDF framebuffer header magic verified (${input.ugdfHeaderMagic.trim()}).`);
    } else {
      findings.push(
        `Invalid UGDF framebuffer header magic "${input.ugdfHeaderMagic}" (expected ${VALID_UGDF_MAGICS.join(' | ')}).`,
      );
    }
  }

  const hasStorageRootFault =
    /unable to mount root fs|vfs:\s*cannot open root|root=.*not found|btrfs:\s*open_ctree failed|ext4-fs error/i.test(
      dmesgText,
    );
  const hasKernelPanic =
    /kernel panic|not syncing|attempted to kill init|bug:\s*unable to handle|general protection fault|oops:|mce:/i.test(
      dmesgText,
    );
  const hasCompositorOrGpuFault =
    /ugdf|compositor|drm:\*error\*|amdgpu.*reset|i915.*gpu hang|display-kit/i.test(dmesgText);

  if (panicLine) {
    findings.push(`Kernel panic/fault line captured: ${panicLine}`);
  }
  if (hasStorageRootFault) {
    findings.push('Root filesystem mount failure detected during early boot.');
  }
  if (hasCompositorOrGpuFault) {
    findings.push('Display/compositor pipeline fault indicators found in crash log.');
  }
  if (input.vmcorePath) {
    findings.push(`kdump vmcore artifact present at ${input.vmcorePath}.`);
  }

  let category: CrashCategory = 'healthy';
  let severity: CrashSeverity = 'info';
  let recommendRollback = false;
  let kdumpExpected = false;
  let recommendedAction = 'No crash indicators detected; generation is healthy.';

  if (hasStorageRootFault) {
    category = 'storage-root';
    severity = 'critical';
    recommendRollback = true;
    kdumpExpected = hasKernelPanic;
    recommendedAction = previousGeneration
      ? `Rollback boot pointer from ${generation} to ${previousGeneration} and run CAS/root verification.`
      : `Verify OCI-CAS root blobs and boot previous known-good generation instead of ${generation}.`;
  } else if (hasKernelPanic) {
    category = 'kernel-panic';
    severity = 'critical';
    recommendRollback = true;
    kdumpExpected = true;
    recommendedAction = previousGeneration
      ? `Collect kdump vmcore if present and rollback from ${generation} to ${previousGeneration}.`
      : `Collect kdump vmcore, inspect kernel-linux triplet, and rollback ${generation}.`;
  } else if (ugdfValid === false || hasCompositorOrGpuFault) {
    category = 'compositor-ugdf';
    severity = 'high';
    recommendRollback = true;
    kdumpExpected = false;
    recommendedAction = previousGeneration
      ? `Fallback to safe framebuffer handoff or rollback ${generation} to ${previousGeneration}.`
      : `Re-initialize UGDF framebuffer handoff and inspect display capability logs for ${generation}.`;
  } else if (panicLine) {
    category = 'boot-handoff';
    severity = 'medium';
    recommendRollback = true;
    kdumpExpected = false;
    recommendedAction = `Inspect boot handoff logs for ${generation} and verify bootloader configuration.`;
  }

  const fingerprint = createHash('sha256')
    .update(
      JSON.stringify({
        generation,
        category,
        ugdfHeaderMagic: input.ugdfHeaderMagic ?? null,
        panicLine,
      }),
    )
    .digest('hex')
    .slice(0, 16);

  return {
    generation,
    previousGeneration,
    category,
    severity,
    ugdfValid,
    hasKernelPanic,
    kdumpExpected,
    vmcorePath: input.vmcorePath ?? null,
    recommendRollback,
    recommendedAction,
    findings,
    fingerprint,
  };
}

function classifyEfiBinary(binaryPath: string): {
  basename: string;
  arch: EfiBinaryArch;
  role: EfiBinaryRole;
  required: boolean;
} {
  const basename = extractBasename(binaryPath);
  const upper = basename.toUpperCase();

  if (upper === 'BOOTX64.EFI') {
    return { basename, arch: 'x86_64', role: 'uefi-bootloader', required: true };
  }
  if (upper === 'BOOTAA64.EFI') {
    return { basename, arch: 'aarch64', role: 'uefi-bootloader', required: true };
  }
  if (upper.startsWith('VMLINUZ')) {
    return { basename, arch: 'kernel-efi-stub', role: 'linux-kernel', required: true };
  }
  return { basename, arch: 'generic', role: 'efi-binary', required: false };
}

/**
 * Plans UEFI Secure Boot PK/KEK/db key generation, firmware enrollment, and
 * PE/COFF signing for Awesome-OS EFI binaries (`BOOTX64.EFI`, `BOOTAA64.EFI`,
 * `vmlinuz-linux`, and any additional targets).
 */
export function planSecureBootEnrollment(
  input: SecureBootPlanInput,
): SecureBootEnrollmentPlan {
  if (!input.keyDir || !input.keyDir.trim()) {
    throw new Error('Secure Boot enrollment plan requires a non-empty keyDir.');
  }

  const keyDir = normalizePosixPath(input.keyDir.trim());
  const includeMicrosoftKeys = input.includeMicrosoftKeys ?? true;

  const rawBinaries =
    input.efiBinaries && input.efiBinaries.length > 0
      ? input.efiBinaries
      : DEFAULT_EFI_BINARIES;

  const seen = new Set<string>();
  const uniqueBinaries: string[] = [];
  for (const bin of rawBinaries) {
    const trimmed = bin.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      uniqueBinaries.push(trimmed);
    }
  }

  const keys: SecureBootKeyArtifact[] = [
    {
      role: 'PK',
      description: 'Platform Key — establishes platform ownership and authorizes KEK updates',
      privateKeyPath: `${keyDir}/PK/PK.key`,
      certificatePath: `${keyDir}/PK/PK.pem`,
      eslPath: `${keyDir}/PK/PK.esl`,
      authPath: `${keyDir}/PK/PK.auth`,
    },
    {
      role: 'KEK',
      description: 'Key Exchange Key — authorizes Signature Database (db/dbx) updates',
      privateKeyPath: `${keyDir}/KEK/KEK.key`,
      certificatePath: `${keyDir}/KEK/KEK.pem`,
      eslPath: `${keyDir}/KEK/KEK.esl`,
      authPath: `${keyDir}/KEK/KEK.auth`,
    },
    {
      role: 'db',
      description: 'Signature Database Key — signs Awesome-OS UEFI bootloaders and kernel stubs',
      privateKeyPath: `${keyDir}/db/db.key`,
      certificatePath: `${keyDir}/db/db.pem`,
      eslPath: `${keyDir}/db/db.esl`,
      authPath: `${keyDir}/db/db.auth`,
    },
  ];

  const dbKey = keys[2]!;
  const binariesToSign: EfiBinarySigningTarget[] = uniqueBinaries.map((binary) => {
    const info = classifyEfiBinary(binary);
    return {
      binary: normalizePosixPath(binary),
      basename: info.basename,
      arch: info.arch,
      role: info.role,
      signingKeyPath: dbKey.privateKeyPath,
      signingCertPath: dbKey.certificatePath,
      required: info.required,
    };
  });

  const enrollmentSteps: SecureBootEnrollmentStep[] = [
    {
      id: 'sb.create-keys',
      order: 1,
      description: `Generate PK, KEK, and db RSA-4096 keypairs under ${keyDir}`,
      command: `sbctl create-keys --export ${keyDir}`,
    },
    {
      id: 'sb.enroll-keys',
      order: 2,
      description: includeMicrosoftKeys
        ? 'Enroll PK, KEK, and db into UEFI firmware (preserving Microsoft vendor OROM/CA keys)'
        : 'Enroll custom Awesome-OS PK, KEK, and db into UEFI firmware (strict custom-only mode)',
      command: includeMicrosoftKeys
        ? `sbctl enroll-keys --microsoft --yes-this-might-brick-my-machine`
        : `sbctl enroll-keys --custom-only`,
    },
  ];

  let nextOrder = enrollmentSteps.length + 1;
  for (const target of binariesToSign) {
    enrollmentSteps.push({
      id: `sb.sign.${target.basename.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
      order: nextOrder++,
      description: `Sign ${target.basename} (${target.arch}) with db key`,
      command: `sbsign --key ${target.signingKeyPath} --cert ${target.signingCertPath} --output ${target.binary} ${target.binary}`,
    });
  }

  enrollmentSteps.push({
    id: 'sb.verify-all',
    order: nextOrder,
    description: 'Verify PE/COFF Authenticode signatures for all registered EFI binaries',
    command: `sbctl verify`,
  });

  const hasBootloader = binariesToSign.some((b) => b.role === 'uefi-bootloader');
  const hasKernel = binariesToSign.some((b) => b.role === 'linux-kernel');

  return {
    keyDir,
    includeMicrosoftKeys,
    keys,
    binariesToSign,
    enrollmentSteps,
    commands: enrollmentSteps.map((s) => s.command),
    readyForEnforcement: hasBootloader && hasKernel,
  };
}

const HEX_64_RE = /^[0-9a-f]{64}$/;

/**
 * Verifies SHA-256 content integrity of OCI-CAS capability blobs and reports
 * any tampered, corrupt, or malformed digests.
 */
export function verifyCasIntegrity(blobs: readonly CasBlobEntry[]): CasIntegrityReport {
  const validDigests: string[] = [];
  const corruptEntries: CorruptCasEntry[] = [];

  for (let i = 0; i < blobs.length; i++) {
    const entry = blobs[i]!;
    const rawExpected = entry.digest.trim().toLowerCase();
    const expectedHex = rawExpected.startsWith('sha256:')
      ? rawExpected.slice('sha256:'.length)
      : rawExpected;

    const actualHex = createHash('sha256').update(entry.content).digest('hex');
    const actualFormatted = `sha256:${actualHex}`;

    if (!HEX_64_RE.test(expectedHex)) {
      corruptEntries.push({
        index: i,
        path: entry.path ?? null,
        capabilityId: entry.capabilityId ?? null,
        expectedDigest: entry.digest,
        actualDigest: actualFormatted,
        reason: 'malformed-digest',
      });
      continue;
    }

    if (expectedHex !== actualHex) {
      corruptEntries.push({
        index: i,
        path: entry.path ?? null,
        capabilityId: entry.capabilityId ?? null,
        expectedDigest: `sha256:${expectedHex}`,
        actualDigest: actualFormatted,
        reason: 'digest-mismatch',
      });
      continue;
    }

    validDigests.push(actualFormatted);
  }

  const ok = corruptEntries.length === 0;
  const summary = ok
    ? `Verified ${blobs.length} OCI-CAS blob(s): all SHA-256 digests intact.`
    : `CAS integrity check failed: ${corruptEntries.length} of ${blobs.length} blob(s) corrupt or tampered.`;

  return {
    ok,
    checkedCount: blobs.length,
    validCount: validDigests.length,
    corruptCount: corruptEntries.length,
    validDigests,
    corruptEntries,
    summary,
  };
}

/**
 * Plans an atomic bootloader generation rollback from a failed generation
 * back to a verified fallback generation.
 */
export function planBootRollback(request: BootRollbackRequest): BootRollbackResult {
  const failedGeneration = request.failedGeneration?.trim();
  const fallbackGeneration = request.fallbackGeneration?.trim();

  if (!failedGeneration || !fallbackGeneration) {
    throw new Error('Boot rollback requires both failedGeneration and fallbackGeneration.');
  }
  if (failedGeneration === fallbackGeneration) {
    throw new Error('Rollback fallbackGeneration must differ from failedGeneration.');
  }

  const markFailedUnbootable = request.markFailedUnbootable ?? true;
  const bootloaderEntryDir = normalizePosixPath(
    request.bootloaderEntryDir ?? '/boot/awesome-os/entries',
  );
  const reason = request.reason?.trim() || 'Emergency recovery rollback triggered';

  const steps = [
    `Verify fallback generation ${fallbackGeneration} entry exists under ${bootloaderEntryDir}.`,
    `Atomically repoint default ttfx-bootloader pointer to ${fallbackGeneration}.`,
  ];

  if (markFailedUnbootable) {
    steps.push(`Mark generation ${failedGeneration} as unbootable in boot-continuity metadata.`);
  }
  steps.push(`Preserve crash bundle and audit record for ${failedGeneration}.`);

  const auditDigest = `sha256:${createHash('sha256')
    .update(
      JSON.stringify({
        failedGeneration,
        fallbackGeneration,
        markFailedUnbootable,
        bootloaderEntryDir,
        reason,
      }),
    )
    .digest('hex')}`;

  return {
    ok: true,
    activeGeneration: fallbackGeneration,
    failedGeneration,
    markedUnbootable: markFailedUnbootable,
    bootloaderEntryDir,
    reason,
    steps,
    auditDigest,
  };
}
