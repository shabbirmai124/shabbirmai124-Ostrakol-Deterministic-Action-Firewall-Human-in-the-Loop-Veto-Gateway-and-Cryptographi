import { generateKeyPairSync, sign, timingSafeEqual, verify } from 'node:crypto';
import { canonicalJson, sha256Hex } from '@ostrakol/policy-engine';
import type { ColophonKeyPair, ColophonSeal, UnsignedColophonEntry } from './types.js';

export const GENESIS_PREV_HASH = '0'.repeat(64);

/**
 * Constant-time equality comparison for strings/hex digests to prevent timing side-channels.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Generates an Ed25519 signing keypair used to stamp Colophon entries and archival seals.
 */
export function generateColophonKeyPair(): ColophonKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const keyId = sha256Hex(publicKey).slice(0, 16);
  return {
    keyId,
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
  };
}

/**
 * Computes the domain-separated SHA-256 entryHash of an unsigned Colophon entry
 * using RFC 8785 key ordering and integer Unix-millisecond timestamps.
 */
export function computeEntryHash(entry: UnsignedColophonEntry): string {
  const canonicalPayload = canonicalJson({
    version: entry.version,
    seq: entry.seq,
    id: entry.id,
    timestampMs: entry.timestampMs,
    runId: entry.runId,
    eventType: entry.eventType,
    actor: entry.actor,
    payload: entry.payload,
    prevHash: entry.prevHash,
  });
  return sha256Hex(`ostrakol:colophon:entry:v1:${canonicalPayload}`);
}

/**
 * Signs a 64-char hex digest with an Ed25519 private key in PEM format.
 */
export function signDigest(digestHex: string, privateKeyPem: string): string {
  const sig = sign(null, Buffer.from(digestHex, 'utf8'), privateKeyPem);
  return sig.toString('base64');
}

/**
 * Verifies an Ed25519 base64 signature over a hex digest.
 */
export function verifyDigest(digestHex: string, signatureB64: string, publicKeyPem: string): boolean {
  try {
    return verify(null, Buffer.from(digestHex, 'utf8'), publicKeyPem, Buffer.from(signatureB64, 'base64'));
  } catch {
    return false;
  }
}

/**
 * Computes a domain-separated binary SHA-256 Merkle root over an ordered list of entry hashes.
 */
export function computeMerkleRoot(entryHashes: string[]): string {
  if (entryHashes.length === 0) {
    return sha256Hex('ostrakol:colophon:merkle:empty');
  }
  let level = entryHashes.map((h) => sha256Hex(`ostrakol:colophon:leaf:${h}`));
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(sha256Hex(`ostrakol:colophon:node:${left}:${right}`));
    }
    level = next;
  }
  return level[0]!;
}

/**
 * Computes the canonical digest for a ColophonSeal used for Ed25519 signing.
 */
export function computeSealDigest(seal: Omit<ColophonSeal, 'signature' | 'keyId'>): string {
  return sha256Hex(`ostrakol:colophon:seal:v1:${canonicalJson(seal)}`);
}

/**
 * Renders a classic archival Colophon printer's emblem for terminal/report presentation.
 */
export function formatColophonStamp(seal: ColophonSeal): string {
  const lines = [
    `╔══════════════════════════════════════════════════════════════════════╗`,
    `║  OSTRAKOL · ARCHIVAL COLOPHON SEAL                                   ║`,
    `╠══════════════════════════════════════════════════════════════════════╣`,
    `║  Run ID      : ${seal.runId.padEnd(54)}║`,
    `║  Range       : seq #${String(seal.fromSeq)} -> #${String(seal.toSeq)} (${seal.entryCount} entries)`.padEnd(71) + `║`,
    `║  Merkle Root : ${seal.merkleRoot.slice(0, 52)}… ║`,
    `║  Tail Hash   : ${seal.tailHash.slice(0, 52)}… ║`,
    `║  Sealed At   : ${seal.sealedAt.padEnd(54)}║`,
    `║  Key / Sig   : ${(seal.keyId ? `${seal.keyId} (Ed25519)` : 'SHA-256 chain only').padEnd(54)}║`,
    `╚══════════════════════════════════════════════════════════════════════╝`,
  ];
  return lines.join('\n');
}
