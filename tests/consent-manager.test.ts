import { describe, expect, it, beforeEach } from "vitest";
import { Cl } from "@stacks/transactions";

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const wallet1 = accounts.get("wallet_1")!;
const wallet2 = accounts.get("wallet_2")!;
const wallet3 = accounts.get("wallet_3")!;
const wallet4 = accounts.get("wallet_4")!;

/*
 * Test Suite for consent-manager Contract
 *
 * This comprehensive test suite covers:
 * - Consent granting and validation
 * - Consent revocation
 * - Consent template creation
 * - Consent history tracking
 * - Consent status checks
 * - Integration with access-control-manager
 * - Error conditions and edge cases
 */

describe("consent-manager contract", () => {

  // Helper function to register users
  const registerDataOwner = (user: string) => {
    simnet.callPublicFn(
      "access-control-manager",
      "register-user",
      [Cl.principal(user), Cl.stringAscii("data-owner"), Cl.principal(deployer)],
      deployer
    );
  };

  const registerResearcher = (user: string) => {
    simnet.callPublicFn(
      "access-control-manager",
      "register-user",
      [Cl.principal(user), Cl.stringAscii("researcher"), Cl.principal(deployer)],
      deployer
    );
  };

  describe("initialization", () => {
    it("should initialize with nonces at 0", () => {
      const consentNonce = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent-id-nonce",
        [],
        deployer
      );
      expect(consentNonce.result).toBeUint(0);

      const historyNonce = simnet.callReadOnlyFn(
        "consent-manager",
        "get-history-id-nonce",
        [],
        deployer
      );
      expect(historyNonce.result).toBeUint(0);

      const templateNonce = simnet.callReadOnlyFn(
        "consent-manager",
        "get-template-id-nonce",
        [],
        deployer
      );
      expect(templateNonce.result).toBeUint(0);
    });
  });

  describe("consent granting", () => {
    beforeEach(() => {
      registerDataOwner(wallet1);
      registerResearcher(wallet2);
    });

    it("should allow data owner to grant consent", () => {
      const consentHash = new Uint8Array(32).fill(1);
      const { result } = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2), // researcher
          Cl.stringAscii("Cancer research study"),
          Cl.stringAscii("specific"),
          Cl.uint(1000), // duration
          Cl.buffer(consentHash)
        ],
        wallet1
      );

      expect(result).toBeOk(Cl.uint(1)); // First consent ID

      // Verify consent was created
      const consent = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent",
        [Cl.uint(1)],
        deployer
      );

      expect(consent.result).not.toBeNone();
    });

    it("should increment consent ID nonce", () => {
      const consentHash = new Uint8Array(32).fill(1);
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii("general"),
          Cl.uint(0), // Never expires
          Cl.buffer(consentHash)
        ],
        wallet1
      );

      const nonce = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent-id-nonce",
        [],
        deployer
      );

      expect(nonce.result).toBeUint(1);
    });

    it("should allow consent with no expiry", () => {
      const consentHash = new Uint8Array(32).fill(1);
      const { result } = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Long-term study"),
          Cl.stringAscii("broad"),
          Cl.uint(0), // Never expires
          Cl.buffer(consentHash)
        ],
        wallet1
      );

      expect(result).toBeOk(Cl.uint(1));
    });

    it("should reject consent from non-data-owner", () => {
      const consentHash = new Uint8Array(32).fill(1);
      const { result } = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii("specific"),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet2 // Researcher, not data owner
      );

      expect(result).toBeErr(Cl.uint(101)); // ERR_NOT_DATA_OWNER
    });

    it("should reject invalid consent type", () => {
      const consentHash = new Uint8Array(32).fill(1);
      const { result } = simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii("invalid-type"),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );

      expect(result).toBeErr(Cl.uint(205)); // ERR_INVALID_CONSENT_TYPE
    });
  });

  describe("consent revocation", () => {
    beforeEach(() => {
      registerDataOwner(wallet1);
      registerResearcher(wallet2);

      // Grant a consent
      const consentHash = new Uint8Array(32).fill(1);
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii("specific"),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );
    });

    it("should allow data owner to revoke consent", () => {
      const { result } = simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [
          Cl.uint(1),
          Cl.stringAscii("Study completed")
        ],
        wallet1
      );

      expect(result).toBeOk(Cl.bool(true));

      // Verify consent is inactive
      const status = simnet.callReadOnlyFn(
        "consent-manager",
        "is-consent-active",
        [Cl.uint(1)],
        deployer
      );

      expect(status.result).toBeErr(Cl.uint(201)); // ERR_CONSENT_INACTIVE
    });

    it("should reject revocation from non-owner", () => {
      const { result } = simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [
          Cl.uint(1),
          Cl.stringAscii("Unauthorized revocation")
        ],
        wallet2 // Researcher, not owner
      );

      expect(result).toBeErr(Cl.uint(101)); // ERR_NOT_DATA_OWNER
    });

    it("should reject revocation of non-existent consent", () => {
      const { result } = simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [
          Cl.uint(999),
          Cl.stringAscii("Reason")
        ],
        wallet1
      );

      expect(result).toBeErr(Cl.uint(200)); // ERR_CONSENT_NOT_FOUND
    });

    it("should reject double revocation", () => {
      // First revocation
      simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(1), Cl.stringAscii("First revocation")],
        wallet1
      );

      // Second revocation attempt
      const { result } = simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(1), Cl.stringAscii("Second revocation")],
        wallet1
      );

      expect(result).toBeErr(Cl.uint(201)); // ERR_CONSENT_INACTIVE
    });
  });

  describe("consent templates", () => {
    beforeEach(() => {
      registerDataOwner(wallet1);
    });

    it("should allow data owner to create template", () => {
      const { result } = simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Standard Research Consent"),
          Cl.stringAscii("Template for general research purposes"),
          Cl.list([
            Cl.stringAscii("participant-name"),
            Cl.stringAscii("research-purpose"),
            Cl.stringAscii("data-usage")
          ])
        ],
        wallet1
      );

      expect(result).toBeOk(Cl.uint(1)); // First template ID

      // Verify template was created
      const template = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent-template",
        [Cl.uint(1)],
        deployer
      );

      expect(template.result).not.toBeNone();
    });

    it("should increment template ID nonce", () => {
      simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Template 1"),
          Cl.stringAscii("Description"),
          Cl.list([Cl.stringAscii("field1")])
        ],
        wallet1
      );

      const nonce = simnet.callReadOnlyFn(
        "consent-manager",
        "get-template-id-nonce",
        [],
        deployer
      );

      expect(nonce.result).toBeUint(1);
    });

    it("should reject template creation from non-data-owner", () => {
      registerResearcher(wallet2);

      const { result } = simnet.callPublicFn(
        "consent-manager",
        "create-consent-template",
        [
          Cl.stringAscii("Template"),
          Cl.stringAscii("Description"),
          Cl.list([Cl.stringAscii("field1")])
        ],
        wallet2 // Researcher
      );

      expect(result).toBeErr(Cl.uint(101)); // ERR_NOT_DATA_OWNER
    });
  });

  describe("consent status checks", () => {
    beforeEach(() => {
      registerDataOwner(wallet1);
      registerResearcher(wallet2);
    });

    it("should return active for valid consent", () => {
      const consentHash = new Uint8Array(32).fill(1);
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii("specific"),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );

      const { result } = simnet.callReadOnlyFn(
        "consent-manager",
        "is-consent-active",
        [Cl.uint(1)],
        deployer
      );

      expect(result).toBeOk(Cl.bool(true));
    });

    it("should return error for non-existent consent", () => {
      const { result } = simnet.callReadOnlyFn(
        "consent-manager",
        "is-consent-active",
        [Cl.uint(999)],
        deployer
      );

      expect(result).toBeErr(Cl.uint(200)); // ERR_CONSENT_NOT_FOUND
    });

    it("should return error for revoked consent", () => {
      const consentHash = new Uint8Array(32).fill(1);
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii("specific"),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );

      simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(1), Cl.stringAscii("Revoked")],
        wallet1
      );

      const { result } = simnet.callReadOnlyFn(
        "consent-manager",
        "is-consent-active",
        [Cl.uint(1)],
        deployer
      );

      expect(result).toBeErr(Cl.uint(201)); // ERR_CONSENT_INACTIVE
    });
  });

  describe("read-only functions", () => {
    it("should return none for non-existent consent", () => {
      const { result } = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent",
        [Cl.uint(999)],
        deployer
      );

      expect(result).toBeNone();
    });

    it("should return none for non-existent template", () => {
      const { result } = simnet.callReadOnlyFn(
        "consent-manager",
        "get-consent-template",
        [Cl.uint(999)],
        deployer
      );

      expect(result).toBeNone();
    });

    it("should return none for non-existent history entry", () => {
      const { result } = simnet.callReadOnlyFn(
        "consent-manager",
        "get-history-entry",
        [Cl.uint(999)],
        deployer
      );

      expect(result).toBeNone();
    });
  });

  describe("consent history tracking", () => {
    beforeEach(() => {
      registerDataOwner(wallet1);
      registerResearcher(wallet2);
    });

    it("should create history entry when granting consent", () => {
      const consentHash = new Uint8Array(32).fill(1);
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii("specific"),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );

      // Check history was created
      const history = simnet.callReadOnlyFn(
        "consent-manager",
        "get-history-entry",
        [Cl.uint(1)],
        deployer
      );

      expect(history.result).not.toBeNone();
    });

    it("should create history entry when revoking consent", () => {
      const consentHash = new Uint8Array(32).fill(1);
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii("specific"),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );

      simnet.callPublicFn(
        "consent-manager",
        "revoke-consent",
        [Cl.uint(1), Cl.stringAscii("Revoked")],
        wallet1
      );

      // Check second history entry was created
      const history = simnet.callReadOnlyFn(
        "consent-manager",
        "get-history-entry",
        [Cl.uint(2)],
        deployer
      );

      expect(history.result).not.toBeNone();
    });

    it("should increment history nonce correctly", () => {
      const consentHash = new Uint8Array(32).fill(1);
      simnet.callPublicFn(
        "consent-manager",
        "grant-consent",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("Research"),
          Cl.stringAscii("specific"),
          Cl.uint(1000),
          Cl.buffer(consentHash)
        ],
        wallet1
      );

      const nonce = simnet.callReadOnlyFn(
        "consent-manager",
        "get-history-id-nonce",
        [],
        deployer
      );

      expect(nonce.result).toBeUint(1);
    });
  });
});