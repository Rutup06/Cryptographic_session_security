import crypto from 'node:crypto';

/**
 * In-memory Refresh Token Family Store supporting:
 * - Token rotation (each refresh invalidates the prior token and issues a new one)
 * - Reuse detection (replaying a previously rotated token revokes the entire family)
 * - Immediate session revocation on logout
 */
export class InMemoryTokenStore {
  constructor() {
    /** @type {Map<string, { userId: string, currentHash: string, usedHashes: Set<string>, revoked: boolean, expiresAt: number }>} */
    this.families = new Map();
  }

  createFamily({ familyId = crypto.randomUUID(), userId, tokenHash, expiresAt }) {
    this.families.set(familyId, {
      userId: String(userId),
      currentHash: tokenHash,
      usedHashes: new Set(),
      revoked: false,
      expiresAt,
    });
    return familyId;
  }

  isFamilyActive(familyId, now = Date.now()) {
    const family = this.families.get(familyId);
    if (!family || family.revoked) {
      return false;
    }
    if (family.expiresAt <= now) {
      family.revoked = true;
      return false;
    }
    return true;
  }

  /**
   * Attempts atomic rotation of a refresh token within its family.
   * If a previously rotated token is replayed, revokes the entire family immediately.
   */
  rotateToken({ familyId, presentedTokenHash, newTokenHash, newExpiresAt, now = Date.now() }) {
    const family = this.families.get(familyId);
    if (!family) {
      return { ok: false, reason: 'FAMILY_NOT_FOUND' };
    }

    if (family.revoked) {
      return { ok: false, reason: 'FAMILY_REVOKED' };
    }

    if (family.expiresAt <= now) {
      family.revoked = true;
      return { ok: false, reason: 'FAMILY_EXPIRED' };
    }

    // Reuse detection: presented token was already rotated earlier!
    if (family.usedHashes.has(presentedTokenHash)) {
      family.revoked = true;
      return { ok: false, reason: 'TOKEN_REUSE_DETECTED' };
    }

    // Constant-time comparison against current active token hash
    const presentedBuf = Buffer.from(presentedTokenHash, 'hex');
    const currentBuf = Buffer.from(family.currentHash, 'hex');
    if (
      presentedBuf.length !== currentBuf.length ||
      !crypto.timingSafeEqual(presentedBuf, currentBuf)
    ) {
      family.revoked = true;
      return { ok: false, reason: 'TOKEN_MISMATCH' };
    }

    // Rotate: archive old hash, install new hash
    family.usedHashes.add(family.currentHash);
    family.currentHash = newTokenHash;
    family.expiresAt = newExpiresAt;

    return { ok: true, userId: family.userId };
  }

  revokeFamily(familyId) {
    const family = this.families.get(familyId);
    if (family) {
      family.revoked = true;
      return true;
    }
    return false;
  }

  revokeAllForUser(userId) {
    let count = 0;
    const target = String(userId);
    for (const family of this.families.values()) {
      if (family.userId === target && !family.revoked) {
        family.revoked = true;
        count += 1;
      }
    }
    return count;
  }
}
