/**
 * Access Control Manager Contract Tests
 * 
 * Comprehensive test suite for the access-control-manager contract.
 * Tests cover user registration, role management, access policies,
 * and access grant workflows.
 * 
 * @author Genomic Data Access System
 * @version 1.0.0
 */

import { describe, expect, it, beforeEach } from "vitest";
import { Cl, cvToValue } from "@stacks/transactions";

// Constants matching contract
const ROLE_DATA_OWNER = "data-owner";
const ROLE_RESEARCHER = "researcher";
const ROLE_AUDITOR = "auditor";
const ROLE_ADMIN = "admin";

const STATUS_PENDING = "pending";
const STATUS_APPROVED = "approved";
const STATUS_REJECTED = "rejected";
const STATUS_REVOKED = "revoked";

const POLICY_OPEN = "open";
const POLICY_RESTRICTED = "restricted";

// Error codes
const ERR_UNAUTHORIZED = 1000;
const ERR_USER_EXISTS = 1001;
const ERR_USER_NOT_FOUND = 1002;
const ERR_INVALID_ROLE = 1003;
const ERR_POLICY_NOT_FOUND = 1004;
const ERR_GRANT_NOT_FOUND = 1005;
const ERR_ALREADY_APPROVED = 1006;
const ERR_ALREADY_REVOKED = 1007;
const ERR_ACCESS_EXPIRED = 1008;
const ERR_CANNOT_SELF_APPROVE = 1009;
const ERR_POLICY_INACTIVE = 1010;
const ERR_INVALID_EXPIRY = 1011;
const ERR_NOT_DATA_OWNER = 1013;

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const wallet1 = accounts.get("wallet_1")!;
const wallet2 = accounts.get("wallet_2")!;
const wallet3 = accounts.get("wallet_3")!;

describe("Access Control Manager Contract", () => {
  
  // =========================================================================
  // USER REGISTRATION TESTS
  // =========================================================================
  describe("User Registration", () => {
    
    it("should allow deployer to register a new user as data-owner", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_DATA_OWNER), Cl.principal(wallet1)],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify user was registered - check result is some and contains expected data
      const userRole = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-user-role",
        [Cl.principal(wallet1)],
        deployer
      );
      
      // Result should be (some ...) - verify by checking it's not none
      expect(userRole.result).not.toBeNull();
      const resultStr = JSON.stringify(userRole.result);
      expect(resultStr).toContain("data-owner");
      expect(resultStr).toContain(wallet1);
    });
    
    it("should allow deployer to register a user as researcher", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_RESEARCHER), Cl.principal(wallet2)],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
    });
    
    it("should fail when non-admin tries to register user", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet2), Cl.stringAscii(ROLE_RESEARCHER), Cl.principal(wallet1)],
        wallet1  // wallet1 is not admin
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
    
    it("should fail when registering user with invalid role", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii("invalid-role"), Cl.principal(wallet1)],
        deployer
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_ROLE));
    });
    
    it("should fail when registering an already existing user", () => {
      // Register first time
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_DATA_OWNER), Cl.principal(wallet1)],
        deployer
      );
      
      // Try to register again
      const result = simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_RESEARCHER), Cl.principal(wallet1)],
        deployer
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_USER_EXISTS));
    });
  });
  
  // =========================================================================
  // USER ROLE MANAGEMENT TESTS
  // =========================================================================
  describe("User Role Management", () => {
    
    beforeEach(() => {
      // Register a user first
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_RESEARCHER), Cl.principal(wallet1)],
        deployer
      );
    });
    
    it("should allow admin to update user role", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "update-user-role",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_DATA_OWNER)],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify role was updated
      const userRole = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-user-role",
        [Cl.principal(wallet1)],
        deployer
      );
      
      const resultStr = JSON.stringify(userRole.result);
      expect(resultStr).toContain("data-owner");
    });
    
    it("should allow admin to deactivate a user", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "deactivate-user",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify user is deactivated
      const isActive = simnet.callReadOnlyFn(
        "access-control-manager",
        "is-user-active",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(isActive.result).toBeBool(false);
    });
    
    it("should allow admin to reactivate a user", () => {
      // First deactivate
      simnet.callPublicFn(
        "access-control-manager",
        "deactivate-user",
        [Cl.principal(wallet1)],
        deployer
      );
      
      // Then reactivate
      const result = simnet.callPublicFn(
        "access-control-manager",
        "reactivate-user",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify user is active again
      const isActive = simnet.callReadOnlyFn(
        "access-control-manager",
        "is-user-active",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(isActive.result).toBeBool(true);
    });
    
    it("should fail to update role for non-existent user", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "update-user-role",
        [Cl.principal(wallet3), Cl.stringAscii(ROLE_AUDITOR)],
        deployer
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_USER_NOT_FOUND));
    });
  });
  
  // =========================================================================
  // ACCESS POLICY TESTS
  // =========================================================================
  describe("Access Policy Management", () => {
    
    beforeEach(() => {
      // Register a data owner
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_DATA_OWNER), Cl.principal(wallet1)],
        deployer
      );
    });
    
    it("should allow data owner to create an access policy", () => {
      const expiresAt = simnet.blockHeight + 1000;
      
      const result = simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii(POLICY_RESTRICTED),
          Cl.uint(expiresAt),
          Cl.stringAscii("Genomic dataset for cancer research")
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0)); // First policy ID is 0
      
      // Verify policy was created
      const policy = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-access-policy",
        [Cl.uint(0)],
        deployer
      );
      
      const resultStr = JSON.stringify(policy.result);
      expect(resultStr).toContain(wallet1);
      expect(resultStr).toContain("dataset-001");
      expect(resultStr).toContain("restricted");
    });
    
    it("should fail when non-data-owner tries to create policy", () => {
      // Register a researcher
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet2), Cl.stringAscii(ROLE_RESEARCHER), Cl.principal(wallet2)],
        deployer
      );
      
      const result = simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-002"),
          Cl.stringAscii(POLICY_OPEN),
          Cl.uint(simnet.blockHeight + 1000),
          Cl.stringAscii("Test dataset")
        ],
        wallet2  // wallet2 is researcher, not data owner
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
    
    it("should fail when creating policy with past expiry", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii(POLICY_RESTRICTED),
          Cl.uint(1), // Already expired
          Cl.stringAscii("Test")
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_EXPIRY));
    });
    
    it("should allow data owner to deactivate their policy", () => {
      // Create policy first
      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii(POLICY_RESTRICTED),
          Cl.uint(simnet.blockHeight + 1000),
          Cl.stringAscii("Test")
        ],
        wallet1
      );
      
      // Deactivate it
      const result = simnet.callPublicFn(
        "access-control-manager",
        "deactivate-policy",
        [Cl.uint(0)],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify policy is no longer valid
      const isValid = simnet.callReadOnlyFn(
        "access-control-manager",
        "is-policy-valid",
        [Cl.uint(0)],
        deployer
      );
      
      expect(isValid.result).toBeBool(false);
    });
  });
  
  // =========================================================================
  // ACCESS REQUEST & GRANT TESTS
  // =========================================================================
  describe("Access Request and Grant Workflow", () => {
    
    beforeEach(() => {
      // Register a data owner
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_DATA_OWNER), Cl.principal(wallet1)],
        deployer
      );
      
      // Register a researcher
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet2), Cl.stringAscii(ROLE_RESEARCHER), Cl.principal(wallet2)],
        deployer
      );
      
      // Create an access policy
      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii(POLICY_RESTRICTED),
          Cl.uint(simnet.blockHeight + 1000),
          Cl.stringAscii("Cancer research dataset")
        ],
        wallet1
      );
    });
    
    it("should allow researcher to request access", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(0), Cl.stringAscii("For cancer biomarker research project")],
        wallet2
      );
      
      expect(result.result).toBeOk(Cl.uint(0)); // First grant ID is 0
      
      // Verify grant was created with pending status
      const grant = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-access-grant",
        [Cl.uint(0)],
        deployer
      );
      
      const resultStr = JSON.stringify(grant.result);
      expect(resultStr).toContain("pending");
      expect(resultStr).toContain(wallet2);
    });
    
    it("should allow data owner to approve access request", () => {
      // Request access first
      simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(0), Cl.stringAscii("For research")],
        wallet2
      );
      
      // Approve the request with 500 block duration
      const result = simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [Cl.uint(0), Cl.uint(500)],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify grant is now valid
      const isValid = simnet.callReadOnlyFn(
        "access-control-manager",
        "is-grant-valid",
        [Cl.uint(0)],
        deployer
      );
      
      expect(isValid.result).toBeBool(true);
    });
    
    it("should allow data owner to reject access request", () => {
      // Request access first
      simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(0), Cl.stringAscii("For research")],
        wallet2
      );
      
      // Reject the request
      const result = simnet.callPublicFn(
        "access-control-manager",
        "reject-access",
        [Cl.uint(0)],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify grant is not valid
      const isValid = simnet.callReadOnlyFn(
        "access-control-manager",
        "is-grant-valid",
        [Cl.uint(0)],
        deployer
      );
      
      expect(isValid.result).toBeBool(false);
    });
    
    it("should allow data owner to revoke approved access", () => {
      // Request and approve access
      simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(0), Cl.stringAscii("For research")],
        wallet2
      );
      
      simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [Cl.uint(0), Cl.uint(500)],
        wallet1
      );
      
      // Revoke the access
      const result = simnet.callPublicFn(
        "access-control-manager",
        "revoke-access",
        [Cl.uint(0)],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify grant is no longer valid
      const isValid = simnet.callReadOnlyFn(
        "access-control-manager",
        "is-grant-valid",
        [Cl.uint(0)],
        deployer
      );
      
      expect(isValid.result).toBeBool(false);
    });
    
    it("should fail when non-researcher tries to request access", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(0), Cl.stringAscii("Test")],
        wallet3  // wallet3 is not registered
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
    
    it("should fail when non-owner tries to approve access", () => {
      // Request access first
      simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(0), Cl.stringAscii("For research")],
        wallet2
      );
      
      // Try to approve as non-owner
      const result = simnet.callPublicFn(
        "access-control-manager",
        "approve-access",
        [Cl.uint(0), Cl.uint(500)],
        wallet2  // wallet2 is requester, not owner
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
    
    it("should prevent data owner from requesting access to their own data", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "request-access",
        [Cl.uint(0), Cl.stringAscii("Self access")],
        wallet1  // wallet1 is the data owner
      );
      
      // This fails because wallet1 is data-owner role, not researcher
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
  });
  
  // =========================================================================
  // ROLE PERMISSIONS TESTS
  // =========================================================================
  describe("Role Permissions", () => {
    
    it("should allow admin to set role permissions", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "set-role-permissions",
        [
          Cl.stringAscii(ROLE_RESEARCHER),
          Cl.bool(true),   // can-request
          Cl.bool(false),  // can-approve
          Cl.bool(false),  // can-audit
          Cl.bool(false),  // can-revoke
          Cl.bool(false)   // can-create-policy
        ],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify permissions were set
      const permissions = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-role-permissions",
        [Cl.stringAscii(ROLE_RESEARCHER)],
        deployer
      );
      
      expect(permissions.result).toBeSome(
        Cl.tuple({
          "can-request": Cl.bool(true),
          "can-approve": Cl.bool(false),
          "can-audit": Cl.bool(false),
          "can-revoke": Cl.bool(false),
          "can-create-policy": Cl.bool(false)
        })
      );
    });
    
    it("should fail when non-admin tries to set role permissions", () => {
      const result = simnet.callPublicFn(
        "access-control-manager",
        "set-role-permissions",
        [
          Cl.stringAscii(ROLE_RESEARCHER),
          Cl.bool(true),
          Cl.bool(true),
          Cl.bool(true),
          Cl.bool(true),
          Cl.bool(true)
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
  });
  
  // =========================================================================
  // READ-ONLY FUNCTION TESTS
  // =========================================================================
  describe("Read-Only Functions", () => {
    
    it("should return correct total policies count", () => {
      // Register data owner
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_DATA_OWNER), Cl.principal(wallet1)],
        deployer
      );
      
      // Create 2 policies
      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii(POLICY_OPEN),
          Cl.uint(simnet.blockHeight + 1000),
          Cl.stringAscii("Test 1")
        ],
        wallet1
      );
      
      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-002"),
          Cl.stringAscii(POLICY_RESTRICTED),
          Cl.uint(simnet.blockHeight + 2000),
          Cl.stringAscii("Test 2")
        ],
        wallet1
      );
      
      const total = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-total-policies",
        [],
        deployer
      );
      
      expect(total.result).toBeUint(2);
    });
    
    it("should identify contract owner correctly", () => {
      const owner = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-contract-owner",
        [],
        wallet1
      );
      
      expect(owner.result).toBePrincipal(deployer);
    });
    
    it("should return user policy count correctly", () => {
      // Register data owner
      simnet.callPublicFn(
        "access-control-manager",
        "register-user",
        [Cl.principal(wallet1), Cl.stringAscii(ROLE_DATA_OWNER), Cl.principal(wallet1)],
        deployer
      );
      
      // Create a policy
      simnet.callPublicFn(
        "access-control-manager",
        "create-access-policy",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii(POLICY_OPEN),
          Cl.uint(simnet.blockHeight + 1000),
          Cl.stringAscii("Test")
        ],
        wallet1
      );
      
      const count = simnet.callReadOnlyFn(
        "access-control-manager",
        "get-user-policy-count",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(count.result).toStrictEqual(Cl.tuple({ count: Cl.uint(1) }));
    });
  });
});
