export {
  constantTimeEqual,
  GENESIS_PREV_HASH,
  computeEntryHash,
  ColophonLedger,
  verifyColophonEntries,
  generateColophonKeyPair,
  signDigest,
  verifyDigest,
  computeMerkleRoot,
} from '@ostrakol/colophon';

export type {
  ColophonEntry,
  UnsignedColophonEntry,
  VerificationIssue,
  VerificationIssueCode,
  VerificationReport,
  ColophonSeal,
  ColophonLedgerOptions,
  ColophonKeyPair,
  WormAnchorCheckpoint,
} from '@ostrakol/colophon';
