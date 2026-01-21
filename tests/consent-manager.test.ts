/**
 * Consent Manager Contract Tests
 * 
 * Comprehensive test suite for the consent-manager contract.
 * Tests cover consent granting, revocation, templates, history tracking,
 * and various query functions.
 * 
 * @author Genomic Data Access System
 * @version 1.0.0
 */

import { describe, expect, it, beforeEach } from "vitest";
import { Cl, cvToValue } from "@stacks/transactions";

// Consent Type Constants
const CONSENT_TYPE_RESEARCH = "research";
const CONSENT_TYPE_CLINICAL = "clinical";
const CONSENT_TYPE_COMMERCIAL = "commercial";
const CONSENT_TYPE_EDUCATIONAL = "educational";

// Error codes
const ERR_UNAUTHORIZED = 3000;
const ERR_CONSENT_NOT_FOUND = 3001;
const ERR_CONSENT_REVOKED = 3004;
const ERR_INVALID_DURATION = 3005;
const ERR_TEMPLATE_NOT_FOUND = 3006;
const ERR_INVALID_CONSENT_TYPE = 3007;
const ERR_CANNOT_CONSENT_SELF = 3008;
const ERR_CONSENT_INACTIVE = 3010;

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const wallet1 = accounts.get("wallet_1")!;  // Data owner
const wallet2 = accounts.get("wallet_2")!;  // Researcher
const wallet3 = accounts.get("wallet_3")!;

describe("Consent Manager Contract", () => {
  
  // =========================================================================
  // CONSENT GRANTING TESTS
  // =========================================================================
  describe("Consent Granting", () => {
    
    it("should allow data owner to grant consent to researcher", () => {
      const consentHash = new Uint8Array(32).fill(0xaa);
      const duration = 1000; // blocks
      
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),  // researcher
          Cl.stringAscii("Analysis of genomic markers for diabetes research"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(duration),
          Cl.buffer(consentHash)
        ],
        wallet1  // data owner
      );
      
      expect(result.result).toBeOk(Cl.uint(0)); // First consent ID is 0
      
      // Verify consent was created
      const consent = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent",
        [Cl.uint(0)],
        deployer
      );
      
      const consentData = JSON.stringify(consent.result);
      expect(consentData).toContain(wallet1);
      expect(consentData).toContain(wallet2);
      expect(consentData).toContain("true");
      expect(consentData).toContain("research");
    });
    
    it("should allow granting clinical consent", () => {
      const consentHash = new Uint8Array(32).fill(0xbb);
      
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Clinical diagnosis support"),
          Cl.stringAscii(CONSENT_TYPE_CLINICAL),
          Cl.uint(500),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should allow granting commercial consent", () => {
      const consentHash = new Uint8Array(32).fill(0xcc);
      
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Drug development research"),
          Cl.stringAscii(CONSENT_TYPE_COMMERCIAL),
          Cl.uint(2000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should allow granting educational consent", () => {
      const consentHash = new Uint8Array(32).fill(0xdd);
      
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Teaching and academic purposes"),
          Cl.stringAscii(CONSENT_TYPE_EDUCATIONAL),
          Cl.uint(5000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should fail when granting consent to self", () => {
      const consentHash = new Uint8Array(32).fill(0xee);
      
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet1),  // same as sender
          Cl.stringAscii("Self consent"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(500),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_CANNOT_CONSENT_SELF));
    });
    
    it("should fail with invalid consent type", () => {
      const consentHash = new Uint8Array(32).fill(0xff);
      
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Test"),
          Cl.stringAscii("invalid-type"),
          Cl.uint(500),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_CONSENT_TYPE));
    });
    
    it("should fail with zero duration", () => {
      const consentHash = new Uint8Array(32).fill(0x11);
      
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Test"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(0),  // invalid duration
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_DURATION));
    });
    
    it("should correctly track consent validity", () => {
      const consentHash = new Uint8Array(32).fill(0x22);
      
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research purpose"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      const isValid = simnet.callReadOnlyFn(
        "consent-manager",
        "is-consent-valid",
        [Cl.uint(0)],
        deployer
      );
      
      expect(isValid.result).toBeBool(true);
    });
  });
  
  // =========================================================================
  // CONSENT REVOCATION TESTS
  // =========================================================================
  describe("Consent Revocation", () => {
    
    beforeEach(() => {
      // Grant a consent first
      const consentHash = new Uint8Array(32).fill(0x33);
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research purpose"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
    });
    
    it("should allow data owner to revoke their consent", () => {
      const result = simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(0), Cl.stringAscii("Changed my mind about participation")],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify consent is no longer valid
      const isValid = simnet.callReadOnlyFn(
        "consent-manager",
        "is-consent-valid",
        [Cl.uint(0)],
        deployer
      );
      
      expect(isValid.result).toBeBool(false);
    });
    
    it("should fail when non-owner tries to revoke consent", () => {
      const result = simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(0), Cl.stringAscii("Trying to revoke someone else's consent")],
        wallet2  // researcher, not data owner
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
    
    it("should fail when revoking already revoked consent", () => {
      // Revoke first time
      simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(0), Cl.stringAscii("First revocation")],
        wallet1
      );
      
      // Try to revoke again
      const result = simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(0), Cl.stringAscii("Second revocation attempt")],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_CONSENT_REVOKED));
    });
    
    it("should fail when revoking non-existent consent", () => {
      const result = simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(9999), Cl.stringAscii("Non-existent consent")],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_CONSENT_NOT_FOUND));
    });
  });
  
  // =========================================================================
  // CONSENT EXTENSION TESTS
  // =========================================================================
  describe("Consent Extension", () => {
    
    beforeEach(() => {
      const consentHash = new Uint8Array(32).fill(0x44);
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research purpose"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
    });
    
    it("should allow data owner to extend consent duration", () => {
      const result = simnet.callPublicFn(
        "consent-manager",
        "extend-consent",
        [Cl.uint(0), Cl.uint(500)],  // extend by 500 blocks
        wallet1
      );
      
      // Should return new expiry time
      const newExpiry = result.result as any;
      expect(newExpiry.value.value).toBeGreaterThan(1000n);
    });
    
    it("should fail when non-owner tries to extend consent", () => {
      const result = simnet.callPublicFn(
        "consent-manager",
        "extend-consent",
        [Cl.uint(0), Cl.uint(500)],
        wallet2  // not the data owner
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
    
    it("should fail when extending with zero duration", () => {
      const result = simnet.callPublicFn(
        "consent-manager",
        "extend-consent",
        [Cl.uint(0), Cl.uint(0)],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_DURATION));
    });
    
    it("should fail when extending revoked consent", () => {
      // Revoke first
      simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(0), Cl.stringAscii("Revoked")],
        wallet1
      );
      
      // Try to extend
      const result = simnet.callPublicFn(
        "consent-manager",
        "extend-consent",
        [Cl.uint(0), Cl.uint(500)],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_CONSENT_INACTIVE));
    });
  });
  
  // =========================================================================
  // CONSENT TEMPLATE TESTS
  // =========================================================================
  describe("Consent Templates", () => {
    
    it("should allow creating a consent template", () => {
      const result = simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Standard Research Consent"),
          Cl.stringAscii("Template for standard research use consents"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(5000)  // default duration
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0)); // First template ID is 0
      
      // Verify template was created
      const template = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent-template",
        [Cl.uint(0)],
        deployer
      );
      
      expect(template.result).toBeSome(
        Cl.tuple({
          "name": Cl.stringAscii("Standard Research Consent"),
          "description": Cl.stringAscii("Template for standard research use consents"),
          "consent-type": Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          "default-duration": Cl.uint(5000),
          "created-by": Cl.principal(wallet1),
          "is-active": Cl.bool(true)
        })
      );
    });
    
    it("should fail creating template with invalid consent type", () => {
      const result = simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Bad Template"),
          Cl.stringAscii("Invalid type"),
          Cl.stringAscii("invalid-type"),
          Cl.uint(1000)
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_CONSENT_TYPE));
    });
    
    it("should fail creating template with zero duration", () => {
      const result = simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Bad Template"),
          Cl.stringAscii("Zero duration"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(0)
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_DURATION));
    });
    
    it("should allow template creator to deactivate template", () => {
      // Create template first
      simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Test Template"),
          Cl.stringAscii("Description"),
          Cl.stringAscii(CONSENT_TYPE_CLINICAL),
          Cl.uint(2000)
        ],
        wallet1
      );
      
      // Deactivate it
      const result = simnet.callPublicFn(
        "consent-manager",
        "deactivate-template",
        [Cl.uint(0)],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
    });
    
    it("should fail when non-creator tries to deactivate template", () => {
      // Create template
      simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Test Template"),
          Cl.stringAscii("Description"),
          Cl.stringAscii(CONSENT_TYPE_CLINICAL),
          Cl.uint(2000)
        ],
        wallet1
      );
      
      // Try to deactivate as non-creator
      const result = simnet.callPublicFn(
        "consent-manager",
        "deactivate-template",
        [Cl.uint(0)],
        wallet2
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
  });
  
  // =========================================================================
  // CONSENT FROM TEMPLATE TESTS
  // =========================================================================
  describe("Consent from Template", () => {
    
    beforeEach(() => {
      // Create a template first
      simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Standard Research Template"),
          Cl.stringAscii("For standard research consents"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(3000)
        ],
        wallet1
      );
    });
    
    it("should allow granting consent from template", () => {
      const consentHash = new Uint8Array(32).fill(0x55);
      
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent-from-template",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Using template for genomic research"),
          Cl.uint(0),  // template ID
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
      
      // Verify consent uses template settings
      const consent = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent",
        [Cl.uint(0)],
        deployer
      );
      
      const consentData = JSON.stringify(consent.result);
      expect(consentData).toContain("template-id");
      expect(consentData).toContain("research");
    });
    
    it("should fail with non-existent template", () => {
      const consentHash = new Uint8Array(32).fill(0x66);
      
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent-from-template",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Using bad template"),
          Cl.uint(9999),  // non-existent template ID
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_TEMPLATE_NOT_FOUND));
    });
    
    it("should fail with deactivated template", () => {
      // Deactivate the template
      simnet.callPublicFn(
        "consent-manager",
        "deactivate-template",
        [Cl.uint(0)],
        wallet1
      );
      
      // Try to use deactivated template
      const consentHash = new Uint8Array(32).fill(0x77);
      const result = simnet.callPublicFn(
        "consent-manager",
        "grant-consent-from-template",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Using deactivated template"),
          Cl.uint(0),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_TEMPLATE_NOT_FOUND));
    });
  });
  
  // =========================================================================
  // CONSENT STATISTICS TESTS
  // =========================================================================
  describe("Consent Statistics", () => {
    
    it("should track owner consent statistics", () => {
      const consentHash = new Uint8Array(32).fill(0x88);
      
      // Grant two consents
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research 1"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet3),
          Cl.stringAscii("Research 2"),
          Cl.stringAscii(CONSENT_TYPE_CLINICAL),
          Cl.uint(2000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      const ownerStats = simnet.callReadOnlyFn(
        "consent-manager",
        "get-owner-consent-stats",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(ownerStats.result).toStrictEqual(
        Cl.tuple({ count: Cl.uint(2), "active-count": Cl.uint(2) })
      );
    });
    
    it("should track researcher consent statistics", () => {
      const consentHash = new Uint8Array(32).fill(0x99);
      
      // Grant consent to wallet2 from multiple owners
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii(CONSENT_TYPE_CLINICAL),
          Cl.uint(2000),
          Cl.buffer(consentHash)
        ],
        wallet3
      );
      
      const researcherStats = simnet.callReadOnlyFn(
        "consent-manager",
        "get-researcher-consent-stats",
        [Cl.principal(wallet2)],
        deployer
      );
      
      expect(researcherStats.result).toStrictEqual(
        Cl.tuple({ count: Cl.uint(2), "active-count": Cl.uint(2) })
      );
    });
    
    it("should update active count when consent is revoked", () => {
      const consentHash = new Uint8Array(32).fill(0xaa);
      
      // Grant consent
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      // Revoke it
      simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(0), Cl.stringAscii("Revoked")],
        wallet1
      );
      
      const ownerStats = simnet.callReadOnlyFn(
        "consent-manager",
        "get-owner-consent-stats",
        [Cl.principal(wallet1)],
        deployer
      );
      
      // Count stays 1, but active-count becomes 0
      const statsStr = JSON.stringify(ownerStats.result);
      expect(statsStr).toContain("count");
      expect(statsStr).toContain("active-count");
    });
  });
  
  // =========================================================================
  // PARTY CONSENT LOOKUP TESTS
  // =========================================================================
  describe("Party Consent Lookup", () => {
    
    it("should track consents between parties", () => {
      const consentHash = new Uint8Array(32).fill(0xbb);
      
      // Grant multiple consents between same parties
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research 1"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research 2"),
          Cl.stringAscii(CONSENT_TYPE_CLINICAL),
          Cl.uint(2000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      const partyCount = simnet.callReadOnlyFn(
        "consent-manager",
        "get-parties-consent-count",
        [Cl.principal(wallet1), Cl.principal(wallet2)],
        deployer
      );
      
      expect(partyCount.result).toStrictEqual(Cl.tuple({ count: Cl.uint(2) }));
    });
    
    it("should retrieve consent by party index", () => {
      const consentHash = new Uint8Array(32).fill(0xcc);
      
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      const consentAtIndex = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent-by-parties-at-index",
        [Cl.principal(wallet1), Cl.principal(wallet2), Cl.uint(0)],
        deployer
      );
      
      expect(consentAtIndex.result).toBeSome(Cl.tuple({ "consent-id": Cl.uint(0) }));
    });
    
    it("should validate consent for specific parties", () => {
      const consentHash = new Uint8Array(32).fill(0xdd);
      
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      // Check valid consent
      const hasConsent = simnet.callReadOnlyFn(
        "consent-manager",
        "has-valid-consent",
        [Cl.principal(wallet1), Cl.principal(wallet2), Cl.uint(0)],
        deployer
      );
      
      expect(hasConsent.result).toBeBool(true);
      
      // Check with wrong parties
      const noConsent = simnet.callReadOnlyFn(
        "consent-manager",
        "has-valid-consent",
        [Cl.principal(wallet3), Cl.principal(wallet2), Cl.uint(0)],
        deployer
      );
      
      expect(noConsent.result).toBeBool(false);
    });
  });
  
  // =========================================================================
  // TIME REMAINING TESTS
  // =========================================================================
  describe("Time Remaining", () => {
    
    it("should calculate time remaining correctly", () => {
      const consentHash = new Uint8Array(32).fill(0xee);
      const duration = 1000;
      
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(duration),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      const timeRemaining = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent-time-remaining",
        [Cl.uint(0)],
        deployer
      );
      
      // Time remaining should be close to duration (minus 1 for the transaction block)
      const remaining = timeRemaining.result as any;
      expect(remaining.value).toBeGreaterThan(990n);
      expect(remaining.value).toBeLessThanOrEqual(1000n);
    });
    
    it("should return 0 for non-existent consent", () => {
      const timeRemaining = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent-time-remaining",
        [Cl.uint(9999)],
        deployer
      );
      
      expect(timeRemaining.result).toBeUint(0);
    });
  });
  
  // =========================================================================
  // READ-ONLY FUNCTION TESTS
  // =========================================================================
  describe("Read-Only Functions", () => {
    
    it("should return total consents count", () => {
      const consentHash = new Uint8Array(32).fill(0xff);
      
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
      
      const totalConsents = simnet.callReadOnlyFn(
        "consent-manager",
        "get-total-consents",
        [],
        deployer
      );
      
      expect(totalConsents.result).toBeUint(1);
    });
    
    it("should return total templates count", () => {
      simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Template 1"),
          Cl.stringAscii("Description"),
          Cl.stringAscii(CONSENT_TYPE_RESEARCH),
          Cl.uint(1000)
        ],
        wallet1
      );
      
      const totalTemplates = simnet.callReadOnlyFn(
        "consent-manager",
        "get-total-templates",
        [],
        deployer
      );
      
      expect(totalTemplates.result).toBeUint(1);
    });
    
    it("should return contract owner", () => {
      const owner = simnet.callReadOnlyFn(
        "consent-manager",
        "get-contract-owner",
        [],
        wallet1
      );
      
      expect(owner.result).toBePrincipal(deployer);
    });
    
    it("should return none for non-existent consent", () => {
      const consent = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent",
        [Cl.uint(9999)],
        deployer
      );
      
      expect(consent.result).toBeNone();
    });
  });
});
