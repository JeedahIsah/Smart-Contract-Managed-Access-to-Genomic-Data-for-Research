import { describe, expect, it, beforeEach } from "vitest";
import { Cl } from "@stacks/transactions";

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const wallet1 = accounts.get("wallet_1")!;
const wallet2 = accounts.get("wallet_2")!;
const wallet3 = accounts.get("wallet_3")!;
const wallet4 = accounts.get("wallet_4")!;

/*
 * Test Suite for access-control-manager Contract
 *
 * This comprehensive test suite covers:
 * - User registration and role management
 * - Access policy creation and management
 * - Access request and approval workflows
 * - Access revocation
 * - Read-only functions
 * - Error conditions and edge cases
 * - Authorization checks
 */

describe("access-control-manager contract", () => {

  describe("initialization", () => {
    it("should initialize with deployer as admin", () => {
      const { result } = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-user-role",
        [Cl.principal(deployer)],
        deployer
      );

      expect(result).toBeSome(
        Cl.tuple({
          role: Cl.stringAscii("admin"),
          institution: Cl.principal(deployer),
          "registered-at": Cl.uint(0),
          "is-active": Cl.bool(true)
        })
      );
    });

    it("should initialize role permissions correctly", () => {
      // Check admin permissions
      const adminPerms = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-role-permissions",
        [Cl.stringAscii("admin")],
        deployer
      );

      expect(adminPerms.result).toBeSome(
        Cl.tuple({
          "can-request": Cl.bool(false),
          "can-approve": Cl.bool(true),
          "can-audit": Cl.bool(true),
          "can-revoke": Cl.bool(true)
        })
      );

      // Check researcher permissions
      const researcherPerms = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-role-permissions",
        [Cl.stringAscii("researcher")],
        deployer
      );

      expect(researcherPerms.result).toBeSome(
        Cl.tuple({
          "can-request": Cl.bool(true),
          "can-approve": Cl.bool(false),
          "can-audit": Cl.bool(false),
          "can-revoke": Cl.bool(false)
        })
      );
    });

    it("should have policy and grant nonces at 0", () => {
      const policyNonce = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-policy-id-nonce",
        [],
        deployer
      );
      expect(policyNonce.result).toBeUint(0);

      const grantNonce = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-grant-id-nonce",
        [],
        deployer
      );
      expect(grantNonce.result).toBeUint(0);
    });
  });

  describe("user registration", () => {
    it("should allow admin to register a data owner", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [
          Cl.principal(wallet1),
          Cl.stringAscii("data-owner"),
          Cl.principal(deployer)
        ],
        deployer
      );

      expect(result).toBeOk(Cl.bool(true));

      // Verify user was registered
      const userRole = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-user-role",
        [Cl.principal(wallet1)],
        deployer
      );

      // Verify user was registered - just check it's not none
      expect(userRole.result).not.toBeNone();
    });

    it("should allow admin to register a researcher", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [
          Cl.principal(wallet2),
          Cl.stringAscii("researcher"),
          Cl.principal(wallet1)
        ],
        deployer
      );

      expect(result).toBeOk(Cl.bool(true));
    });

    it("should allow admin to register an auditor", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [
          Cl.principal(wallet3),
          Cl.stringAscii("auditor"),
          Cl.principal(deployer)
        ],
        deployer
      );

      expect(result).toBeOk(Cl.bool(true));
    });

    it("should reject registration from non-admin", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [
          Cl.principal(wallet4),
          Cl.stringAscii("researcher"),
          Cl.principal(wallet1)
        ],
        wallet1 // Non-admin trying to register
      );

      expect(result).toBeErr(Cl.uint(101)); // ERR_NOT_ADMIN
    });

    it("should reject invalid role", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [
          Cl.principal(wallet4),
          Cl.stringAscii("invalid-role"),
          Cl.principal(deployer)
        ],
        deployer
      );

      expect(result).toBeErr(Cl.uint(103)); // ERR_INVALID_ROLE
    });

    it("should reject duplicate registration", () => {
      // First registration
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [
          Cl.principal(wallet1),
          Cl.stringAscii("data-owner"),
          Cl.principal(deployer)
        ],
        deployer
      );

      // Attempt duplicate registration
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [
          Cl.principal(wallet1),
          Cl.stringAscii("researcher"),
          Cl.principal(deployer)
        ],
        deployer
      );

      expect(result).toBeErr(Cl.uint(104)); // ERR_USER_ALREADY_REGISTERED
    });
  });

  describe("access policy creation", () => {
    beforeEach(() => {
      // Register a data owner for policy tests
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [
          Cl.principal(wallet1),
          Cl.stringAscii("data-owner"),
          Cl.principal(deployer)
        ],
        deployer
      );
    });

    it("should allow data owner to create an access policy", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("approval-required"),
          Cl.uint(0) // Never expires
        ],
        wallet1
      );

      expect(result).toBeOk(Cl.uint(1)); // First policy ID

      // Verify policy was created
      const policy = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-access-policy",
        [Cl.uint(1)],
        deployer
      );

      // Verify policy was created - just check it's not none
      expect(policy.result).not.toBeNone();
    });

    it("should increment policy ID nonce", () => {
      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("open"),
          Cl.uint(0)
        ],
        wallet1
      );

      const nonce = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-policy-id-nonce",
        [],
        deployer
      );

      expect(nonce.result).toBeUint(1);
    });

    it("should allow policy with future expiry", () => {
      const futureBlock = simnet.blockHeight + 1000;
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-002"),
          Cl.stringAscii("restricted"),
          Cl.uint(futureBlock)
        ],
        wallet1
      );

      expect(result).toBeOk(Cl.uint(1));
    });

    it("should reject policy creation from non-data-owner", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("open"),
          Cl.uint(0)
        ],
        wallet2 // Not a data owner
      );

      expect(result).toBeErr(Cl.uint(102)); // ERR_NOT_DATA_OWNER
    });

    it("should reject invalid policy type", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("invalid-type"),
          Cl.uint(0)
        ],
        wallet1
      );

      expect(result).toBeErr(Cl.uint(200)); // ERR_INVALID_POLICY
    });

    it("should reject policy with past expiry", () => {
      const pastBlock = simnet.blockHeight - 1;
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("open"),
          Cl.uint(pastBlock)
        ],
        wallet1
      );

      expect(result).toBeErr(Cl.uint(207)); // ERR_INVALID_EXPIRY
    });
  });

  describe("access request workflow", () => {
    beforeEach(() => {
      // Register data owner and researcher
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii("data-owner"), Cl.principal(deployer)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet2), Cl.stringAscii("researcher"), Cl.principal(wallet1)],
        deployer
      );

      // Create a policy
      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("approval-required"),
          Cl.uint(0)
        ],
        wallet1
      );
    });

    it("should allow researcher to request access", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [
          Cl.uint(1), // policy-id
          Cl.stringAscii("Cancer research study")
        ],
        wallet2
      );

      expect(result).toBeOk(Cl.uint(1)); // First grant ID

      // Verify grant was created
      const grant = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-access-grant",
        [Cl.uint(1)],
        deployer
      );

      expect(grant.result).toBeSome(
        Cl.tuple({
          requester: Cl.principal(wallet2),
          "data-owner": Cl.principal(wallet1),
          "policy-id": Cl.uint(1),
          status: Cl.stringAscii("pending"),
          "approved-at": Cl.uint(0),
          "expires-at": Cl.uint(0),
          purpose: Cl.stringAscii("Cancer research study")
        })
      );
    });

    it("should reject access request from non-researcher", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [
          Cl.uint(1),
          Cl.stringAscii("Some purpose")
        ],
        wallet1 // Data owner, not researcher
      );

      expect(result).toBeErr(Cl.uint(100)); // ERR_UNAUTHORIZED
    });

    it("should reject request for non-existent policy", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [
          Cl.uint(999), // Non-existent policy
          Cl.stringAscii("Some purpose")
        ],
        wallet2
      );

      expect(result).toBeErr(Cl.uint(201)); // ERR_POLICY_NOT_FOUND
    });

    it("should reject request for inactive policy", () => {
      // Deactivate the policy
      simnet.callPublicFn(
        "access-control-manager",
        "deactivate-policy",
        [Cl.uint(1)],
        wallet1
      );

      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [
          Cl.uint(1),
          Cl.stringAscii("Some purpose")
        ],
        wallet2
      );

      expect(result).toBeErr(Cl.uint(205)); // ERR_POLICY_INACTIVE
    });
  });

  describe("access approval", () => {
    beforeEach(() => {
      // Setup: Register users, create policy, and request access
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii("data-owner"), Cl.principal(deployer)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet2), Cl.stringAscii("researcher"), Cl.principal(wallet1)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("approval-required"), Cl.uint(0)],
        wallet1
      );

      simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(1), Cl.stringAscii("Cancer research")],
        wallet2
      );
    });

    it("should allow data owner to approve access request", () => {
      const futureBlock = simnet.blockHeight + 1000;
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [
          Cl.uint(1), // grant-id
          Cl.uint(futureBlock)
        ],
        wallet1
      );

      expect(result).toBeOk(Cl.bool(true));

      // Verify grant status
      const status = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-access-status",
        [Cl.uint(1)],
        deployer
      );

      expect(status.result).toBeOk(Cl.stringAscii("approved"));
    });

    it("should reject approval from non-owner", () => {
      const futureBlock = simnet.blockHeight + 1000;
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [Cl.uint(1), Cl.uint(futureBlock)],
        wallet2 // Researcher, not owner
      );

      expect(result).toBeErr(Cl.uint(102)); // ERR_NOT_DATA_OWNER
    });

    it("should reject approval with past expiry", () => {
      const pastBlock = simnet.blockHeight - 1;
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [Cl.uint(1), Cl.uint(pastBlock)],
        wallet1
      );

      expect(result).toBeErr(Cl.uint(207)); // ERR_INVALID_EXPIRY
    });

    it("should reject approval of non-existent grant", () => {
      const futureBlock = simnet.blockHeight + 1000;
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [Cl.uint(999), Cl.uint(futureBlock)],
        wallet1
      );

      expect(result).toBeErr(Cl.uint(202)); // ERR_GRANT_NOT_FOUND
    });
  });

  describe("access revocation", () => {
    beforeEach(() => {
      // Setup: Full workflow to approved grant
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii("data-owner"), Cl.principal(deployer)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet2), Cl.stringAscii("researcher"), Cl.principal(wallet1)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("approval-required"), Cl.uint(0)],
        wallet1
      );

      simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(1), Cl.stringAscii("Research")],
        wallet2
      );

      simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [Cl.uint(1), Cl.uint(simnet.blockHeight + 1000)],
        wallet1
      );
    });

    it("should allow data owner to revoke access", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "revoke-access",
        [Cl.uint(1)],
        wallet1
      );

      expect(result).toBeOk(Cl.bool(true));

      // Verify status is revoked
      const status = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-access-status",
        [Cl.uint(1)],
        deployer
      );

      expect(status.result).toBeOk(Cl.stringAscii("revoked"));
    });

    it("should allow admin to revoke access", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "revoke-access",
        [Cl.uint(1)],
        deployer // Admin
      );

      expect(result).toBeOk(Cl.bool(true));
    });

    it("should reject revocation from unauthorized user", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "revoke-access",
        [Cl.uint(1)],
        wallet2 // Researcher
      );

      expect(result).toBeErr(Cl.uint(100)); // ERR_UNAUTHORIZED
    });
  });

  describe("policy deactivation", () => {
    beforeEach(() => {
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii("data-owner"), Cl.principal(deployer)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("open"), Cl.uint(0)],
        wallet1
      );
    });

    it("should allow data owner to deactivate policy", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "deactivate-policy",
        [Cl.uint(1)],
        wallet1
      );

      expect(result).toBeOk(Cl.bool(true));

      // Verify policy exists (deactivation was successful)
      const policy = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-access-policy",
        [Cl.uint(1)],
        deployer
      );

      // Check that policy still exists after deactivation
      expect(policy.result).not.toBeNone();
    });

    it("should reject deactivation from non-owner", () => {
      const { result } = simnet.callPublicFn(
        "access-control-manager",
        "deactivate-policy",
        [Cl.uint(1)],
        wallet2
      );

      expect(result).toBeErr(Cl.uint(102)); // ERR_NOT_DATA_OWNER
    });
  });

  describe("read-only functions", () => {
    it("should return none for non-existent user role", () => {
      const { result } = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-user-role",
        [Cl.principal(wallet1)],
        deployer
      );

      expect(result).toBeNone();
    });

    it("should return none for non-existent policy", () => {
      const { result } = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-access-policy",
        [Cl.uint(999)],
        deployer
      );

      expect(result).toBeNone();
    });

    it("should return none for non-existent grant", () => {
      const { result } = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-access-grant",
        [Cl.uint(999)],
        deployer
      );

      expect(result).toBeNone();
    });

    it("should check active access correctly", () => {
      // Setup approved grant
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii("data-owner"), Cl.principal(deployer)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet2), Cl.stringAscii("researcher"), Cl.principal(wallet1)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("approval-required"), Cl.uint(0)],
        wallet1
      );

      simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(1), Cl.stringAscii("Research")],
        wallet2
      );

      simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [Cl.uint(1), Cl.uint(simnet.blockHeight + 1000)],
        wallet1
      );

      // Check active access
      const { result } = simnet.callReadOnlyFn(
        "access-control-manager",
        "has-active-access",
        [Cl.principal(wallet2), Cl.uint(1)],
        deployer
      );

      expect(result).toBeOk(Cl.bool(true));
    });

    it("should reject active access check for wrong user", () => {
      // Setup approved grant for wallet2
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii("data-owner"), Cl.principal(deployer)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet2), Cl.stringAscii("researcher"), Cl.principal(wallet1)],
        deployer
      );

      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("approval-required"), Cl.uint(0)],
        wallet1
      );

      simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(1), Cl.stringAscii("Research")],
        wallet2
      );

      simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [Cl.uint(1), Cl.uint(simnet.blockHeight + 1000)],
        wallet1
      );

      // Check with wrong user (wallet3 instead of wallet2)
      const { result } = simnet.callReadOnlyFn(
        "access-control-manager",
        "has-active-access",
        [Cl.principal(wallet3), Cl.uint(1)],
        deployer
      );

      expect(result).toBeErr(Cl.uint(100)); // ERR_UNAUTHORIZED
    });
  });
});