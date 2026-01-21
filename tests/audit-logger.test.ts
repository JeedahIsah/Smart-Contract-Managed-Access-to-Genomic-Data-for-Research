/**
 * Audit Logger Contract Tests
 * 
 * Comprehensive test suite for the audit-logger contract.
 * Tests cover event logging, caller authorization, compliance reporting,
 * and various query functions for audit trails.
 * 
 * @author Genomic Data Access System
 * @version 1.0.0
 */

import { describe, expect, it, beforeEach } from "vitest";
import { Cl, cvToValue } from "@stacks/transactions";

// Event Type Constants
const EVENT_ACCESS_REQUEST = "access-request";
const EVENT_ACCESS_APPROVED = "access-approved";
const EVENT_CONSENT_GRANTED = "consent-granted";
const EVENT_CONSENT_REVOKED = "consent-revoked";
const EVENT_DATA_REGISTERED = "data-registered";

// Status Constants
const STATUS_SUCCESS = "success";
const STATUS_PENDING = "pending";

// Severity Constants
const SEVERITY_INFO = "info";
const SEVERITY_WARNING = "warning";
const SEVERITY_CRITICAL = "critical";

// Report Type Constants
const REPORT_ACCESS = "access-report";
const REPORT_COMPLIANCE = "compliance-report";

// Error codes
const ERR_UNAUTHORIZED = 2000;
const ERR_CALLER_NOT_AUTHORIZED = 2005;
const ERR_INVALID_DATE_RANGE = 2002;

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const wallet1 = accounts.get("wallet_1")!;
const wallet2 = accounts.get("wallet_2")!;
const wallet3 = accounts.get("wallet_3")!;

describe("Audit Logger Contract", () => {
  
  // =========================================================================
  // CALLER AUTHORIZATION TESTS
  // =========================================================================
  describe("Caller Authorization", () => {
    
    it("should allow deployer to authorize a caller", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "authorize-caller",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify caller is authorized
      const isAuthorized = simnet.callReadOnlyFn(
        "audit-logger",
        "is-caller-authorized",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(isAuthorized.result).toBeBool(true);
    });
    
    it("should allow deployer to revoke caller authorization", () => {
      // First authorize
      simnet.callPublicFn(
        "audit-logger",
        "authorize-caller",
        [Cl.principal(wallet1)],
        deployer
      );
      
      // Then revoke
      const result = simnet.callPublicFn(
        "audit-logger",
        "revoke-caller",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify caller is no longer authorized
      const isAuthorized = simnet.callReadOnlyFn(
        "audit-logger",
        "is-caller-authorized",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(isAuthorized.result).toBeBool(false);
    });
    
    it("should fail when non-owner tries to authorize caller", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "authorize-caller",
        [Cl.principal(wallet2)],
        wallet1  // wallet1 is not owner
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
    
    it("should fail when non-owner tries to revoke caller", () => {
      // First authorize as deployer
      simnet.callPublicFn(
        "audit-logger",
        "authorize-caller",
        [Cl.principal(wallet1)],
        deployer
      );
      
      // Try to revoke as non-owner
      const result = simnet.callPublicFn(
        "audit-logger",
        "revoke-caller",
        [Cl.principal(wallet1)],
        wallet2  // wallet2 is not owner
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
    
    it("should show contract owner as always authorized", () => {
      const isAuthorized = simnet.callReadOnlyFn(
        "audit-logger",
        "is-caller-authorized",
        [Cl.principal(deployer)],
        wallet1
      );
      
      expect(isAuthorized.result).toBeBool(true);
    });
  });
  
  // =========================================================================
  // EVENT LOGGING TESTS
  // =========================================================================
  describe("Event Logging", () => {
    
    it("should allow authorized caller to log an event", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "log-event",
        [
          Cl.stringAscii(EVENT_ACCESS_REQUEST),
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("request-submitted"),
          Cl.stringAscii("User requested access to genomic dataset"),
          Cl.stringAscii(STATUS_PENDING),
          Cl.stringAscii(SEVERITY_INFO),
          Cl.uint(1)
        ],
        deployer  // deployer is always authorized
      );
      
      expect(result.result).toBeOk(Cl.uint(0)); // First event ID is 0
      
      // Verify event was logged
      const event = simnet.callReadOnlyFn(
        "audit-logger",
        "get-event",
        [Cl.uint(0)],
        deployer
      );
      
      const resultStr = JSON.stringify(event.result);
      expect(resultStr).toContain("access-request");
      expect(resultStr).toContain(deployer);
      expect(resultStr).toContain("dataset-001");
      expect(resultStr).toContain("request-submitted");
    });
    
    it("should fail when unauthorized caller tries to log event", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "log-event",
        [
          Cl.stringAscii(EVENT_ACCESS_REQUEST),
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("test"),
          Cl.stringAscii("Test event"),
          Cl.stringAscii(STATUS_SUCCESS),
          Cl.stringAscii(SEVERITY_INFO),
          Cl.uint(0)
        ],
        wallet1  // wallet1 is not authorized
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_CALLER_NOT_AUTHORIZED));
    });
    
    it("should allow newly authorized caller to log events", () => {
      // Authorize wallet1
      simnet.callPublicFn(
        "audit-logger",
        "authorize-caller",
        [Cl.principal(wallet1)],
        deployer
      );
      
      // Now wallet1 should be able to log events
      const result = simnet.callPublicFn(
        "audit-logger",
        "log-event",
        [
          Cl.stringAscii(EVENT_DATA_REGISTERED),
          Cl.stringAscii("dataset-002"),
          Cl.stringAscii("data-registered"),
          Cl.stringAscii("New dataset registered"),
          Cl.stringAscii(STATUS_SUCCESS),
          Cl.stringAscii(SEVERITY_INFO),
          Cl.uint(2)
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should increment total events counter", () => {
      // Log multiple events
      simnet.callPublicFn(
        "audit-logger",
        "log-event",
        [
          Cl.stringAscii(EVENT_ACCESS_REQUEST),
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("request-1"),
          Cl.stringAscii("Event 1"),
          Cl.stringAscii(STATUS_SUCCESS),
          Cl.stringAscii(SEVERITY_INFO),
          Cl.uint(1)
        ],
        deployer
      );
      
      simnet.callPublicFn(
        "audit-logger",
        "log-event",
        [
          Cl.stringAscii(EVENT_ACCESS_APPROVED),
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("approved-1"),
          Cl.stringAscii("Event 2"),
          Cl.stringAscii(STATUS_SUCCESS),
          Cl.stringAscii(SEVERITY_INFO),
          Cl.uint(1)
        ],
        deployer
      );
      
      const totalEvents = simnet.callReadOnlyFn(
        "audit-logger",
        "get-total-events",
        [],
        deployer
      );
      
      expect(totalEvents.result).toBeUint(2);
    });
  });
  
  // =========================================================================
  // CONVENIENCE LOGGING FUNCTIONS TESTS
  // =========================================================================
  describe("Convenience Logging Functions", () => {
    
    it("should log access request using convenience function", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "log-access-request",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("Researcher requested access for cancer study"),
          Cl.uint(5)
        ],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
      
      // Verify correct event type was set
      const event = simnet.callReadOnlyFn(
        "audit-logger",
        "get-event",
        [Cl.uint(0)],
        deployer
      );
      
      const eventData = JSON.stringify(event.result);
      expect(eventData).toContain("access-request");
      expect(eventData).toContain("pending");
    });
    
    it("should log access approved using convenience function", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "log-access-approved",
        [
          Cl.stringAscii("dataset-001"),
          Cl.stringAscii("Data owner approved the access request"),
          Cl.uint(5)
        ],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should log consent granted using convenience function", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "log-consent-granted",
        [
          Cl.stringAscii("consent-001"),
          Cl.stringAscii("Participant granted consent for research use"),
          Cl.uint(10)
        ],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should log consent revoked using convenience function", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "log-consent-revoked",
        [
          Cl.stringAscii("consent-001"),
          Cl.stringAscii("Participant withdrew consent"),
          Cl.uint(10)
        ],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
      
      // Verify warning severity for revocation
      const event = simnet.callReadOnlyFn(
        "audit-logger",
        "get-event",
        [Cl.uint(0)],
        deployer
      );
      
      const eventData = JSON.stringify(event.result);
      expect(eventData).toContain("warning");
    });
    
    it("should log data registered using convenience function", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "log-data-registered",
        [
          Cl.stringAscii("dataset-003"),
          Cl.stringAscii("New genomic dataset uploaded"),
          Cl.uint(15)
        ],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should log security event with critical severity", () => {
      const result = simnet.callPublicFn(
        "audit-logger",
        "log-security-event",
        [
          Cl.stringAscii("system"),
          Cl.stringAscii("unauthorized-access-attempt"),
          Cl.stringAscii("Multiple failed access attempts detected")
        ],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
      
      // Verify critical severity
      const event = simnet.callReadOnlyFn(
        "audit-logger",
        "get-event",
        [Cl.uint(0)],
        deployer
      );
      
      const eventData = JSON.stringify(event.result);
      expect(eventData).toContain("critical");
    });
  });
  
  // =========================================================================
  // COMPLIANCE REPORTING TESTS
  // =========================================================================
  describe("Compliance Reporting", () => {
    
    it("should allow authorized caller to generate compliance report", () => {
      const reportHash = new Uint8Array(32).fill(0xab);
      
      const result = simnet.callPublicFn(
        "audit-logger",
        "generate-compliance-report",
        [
          Cl.stringAscii(REPORT_COMPLIANCE),
          Cl.uint(1),      // period-start
          Cl.uint(1000),   // period-end
          Cl.uint(50),     // event-count
          Cl.buffer(reportHash)
        ],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.uint(0)); // First report ID is 0
      
      // Verify report was created
      const report = simnet.callReadOnlyFn(
        "audit-logger",
        "get-compliance-report",
        [Cl.uint(0)],
        deployer
      );
      
      const reportData = JSON.stringify(report.result);
      expect(reportData).toContain(deployer);
      expect(reportData).toContain("compliance-report");
    });
    
    it("should fail with invalid date range (start >= end)", () => {
      const reportHash = new Uint8Array(32).fill(0xcd);
      
      const result = simnet.callPublicFn(
        "audit-logger",
        "generate-compliance-report",
        [
          Cl.stringAscii(REPORT_ACCESS),
          Cl.uint(1000),   // period-start (after end)
          Cl.uint(500),    // period-end
          Cl.uint(0),
          Cl.buffer(reportHash)
        ],
        deployer
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_DATE_RANGE));
    });
    
    it("should fail when unauthorized caller tries to generate report", () => {
      const reportHash = new Uint8Array(32).fill(0xef);
      
      const result = simnet.callPublicFn(
        "audit-logger",
        "generate-compliance-report",
        [
          Cl.stringAscii(REPORT_COMPLIANCE),
          Cl.uint(1),
          Cl.uint(1000),
          Cl.uint(10),
          Cl.buffer(reportHash)
        ],
        wallet1  // unauthorized
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_CALLER_NOT_AUTHORIZED));
    });
    
    it("should increment total reports counter", () => {
      const reportHash = new Uint8Array(32).fill(0x12);
      
      // Generate multiple reports
      simnet.callPublicFn(
        "audit-logger",
        "generate-compliance-report",
        [
          Cl.stringAscii(REPORT_ACCESS),
          Cl.uint(1),
          Cl.uint(500),
          Cl.uint(25),
          Cl.buffer(reportHash)
        ],
        deployer
      );
      
      simnet.callPublicFn(
        "audit-logger",
        "generate-compliance-report",
        [
          Cl.stringAscii(REPORT_COMPLIANCE),
          Cl.uint(500),
          Cl.uint(1000),
          Cl.uint(30),
          Cl.buffer(reportHash)
        ],
        deployer
      );
      
      const totalReports = simnet.callReadOnlyFn(
        "audit-logger",
        "get-total-reports",
        [],
        deployer
      );
      
      expect(totalReports.result).toBeUint(2);
    });
  });
  
  // =========================================================================
  // ACTOR EVENT INDEX TESTS
  // =========================================================================
  describe("Actor Event Indexing", () => {
    
    beforeEach(() => {
      // Authorize wallet1 so we can log events from different actors
      simnet.callPublicFn(
        "audit-logger",
        "authorize-caller",
        [Cl.principal(wallet1)],
        deployer
      );
    });
    
    it("should correctly index events by actor", () => {
      // Log events from deployer
      simnet.callPublicFn(
        "audit-logger",
        "log-access-request",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("Request 1"), Cl.uint(1)],
        deployer
      );
      
      simnet.callPublicFn(
        "audit-logger",
        "log-access-approved",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("Approved 1"), Cl.uint(1)],
        deployer
      );
      
      // Check actor event count
      const actorCount = simnet.callReadOnlyFn(
        "audit-logger",
        "get-actor-event-count",
        [Cl.principal(deployer)],
        wallet2
      );
      
      expect(actorCount.result).toStrictEqual(Cl.tuple({ count: Cl.uint(2) }));
    });
    
    it("should retrieve event ID at actor index", () => {
      // Log event from deployer
      simnet.callPublicFn(
        "audit-logger",
        "log-access-request",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("Request 1"), Cl.uint(1)],
        deployer
      );
      
      // Get event ID at index 0 for deployer
      const eventAtIndex = simnet.callReadOnlyFn(
        "audit-logger",
        "get-actor-event-at-index",
        [Cl.principal(deployer), Cl.uint(0)],
        wallet2
      );
      
      expect(eventAtIndex.result).toBeSome(Cl.tuple({ "event-id": Cl.uint(0) }));
    });
  });
  
  // =========================================================================
  // RESOURCE EVENT INDEX TESTS
  // =========================================================================
  describe("Resource Event Indexing", () => {
    
    it("should correctly index events by resource", () => {
      // Log multiple events for same resource
      simnet.callPublicFn(
        "audit-logger",
        "log-access-request",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("Request 1"), Cl.uint(1)],
        deployer
      );
      
      simnet.callPublicFn(
        "audit-logger",
        "log-access-approved",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("Approved 1"), Cl.uint(1)],
        deployer
      );
      
      // Check resource event count
      const resourceCount = simnet.callReadOnlyFn(
        "audit-logger",
        "get-resource-event-count",
        [Cl.stringAscii("dataset-001")],
        wallet1
      );
      
      expect(resourceCount.result).toStrictEqual(Cl.tuple({ count: Cl.uint(2) }));
    });
    
    it("should retrieve event ID at resource index", () => {
      // Log event
      simnet.callPublicFn(
        "audit-logger",
        "log-data-registered",
        [Cl.stringAscii("dataset-002"), Cl.stringAscii("Registered"), Cl.uint(5)],
        deployer
      );
      
      // Get event ID at index 0 for resource
      const eventAtIndex = simnet.callReadOnlyFn(
        "audit-logger",
        "get-resource-event-at-index",
        [Cl.stringAscii("dataset-002"), Cl.uint(0)],
        wallet1
      );
      
      expect(eventAtIndex.result).toBeSome(Cl.tuple({ "event-id": Cl.uint(0) }));
    });
  });
  
  // =========================================================================
  // DAILY STATISTICS TESTS
  // =========================================================================
  describe("Daily Statistics", () => {
    
    it("should update daily statistics when logging events", () => {
      // Log some events
      simnet.callPublicFn(
        "audit-logger",
        "log-access-request",
        [Cl.stringAscii("dataset-001"), Cl.stringAscii("Request"), Cl.uint(1)],
        deployer
      );
      
      simnet.callPublicFn(
        "audit-logger",
        "log-consent-granted",
        [Cl.stringAscii("consent-001"), Cl.stringAscii("Granted"), Cl.uint(2)],
        deployer
      );
      
      simnet.callPublicFn(
        "audit-logger",
        "log-security-event",
        [Cl.stringAscii("system"), Cl.stringAscii("alert"), Cl.stringAscii("Critical event")],
        deployer
      );
      
      // Get current day stats
      const currentDay = simnet.callReadOnlyFn(
        "audit-logger",
        "get-current-day",
        [],
        deployer
      );
      
      const dayStats = simnet.callReadOnlyFn(
        "audit-logger",
        "get-daily-stats",
        [currentDay.result],
        deployer
      );
      
      const statsStr = JSON.stringify(dayStats.result);
      expect(statsStr).toContain("total-events");
      expect(statsStr).toContain("critical-events");
    });
    
    it("should return zero stats for days with no events", () => {
      const dayStats = simnet.callReadOnlyFn(
        "audit-logger",
        "get-daily-stats",
        [Cl.uint(99999)], // Far future day
        deployer
      );
      
      expect(dayStats.result).toStrictEqual(
        Cl.tuple({
          "total-events": Cl.uint(0),
          "access-events": Cl.uint(0),
          "consent-events": Cl.uint(0),
          "critical-events": Cl.uint(0)
        })
      );
    });
  });
  
  // =========================================================================
  // READ-ONLY FUNCTION TESTS
  // =========================================================================
  describe("Read-Only Functions", () => {
    
    it("should return contract owner correctly", () => {
      const owner = simnet.callReadOnlyFn(
        "audit-logger",
        "get-contract-owner",
        [],
        wallet1
      );
      
      expect(owner.result).toBePrincipal(deployer);
    });
    
    it("should return caller authorization details", () => {
      // Authorize wallet1
      simnet.callPublicFn(
        "audit-logger",
        "authorize-caller",
        [Cl.principal(wallet1)],
        deployer
      );
      
      const authDetails = simnet.callReadOnlyFn(
        "audit-logger",
        "get-caller-authorization",
        [Cl.principal(wallet1)],
        wallet2
      );
      
      const detailsStr = JSON.stringify(authDetails.result);
      expect(detailsStr).toContain("is-authorized");
      expect(detailsStr).toContain("true");
    });
    
    it("should return none for non-existent event", () => {
      const event = simnet.callReadOnlyFn(
        "audit-logger",
        "get-event",
        [Cl.uint(9999)],
        deployer
      );
      
      expect(event.result).toBeNone();
    });
    
    it("should return none for non-existent report", () => {
      const report = simnet.callReadOnlyFn(
        "audit-logger",
        "get-compliance-report",
        [Cl.uint(9999)],
        deployer
      );
      
      expect(report.result).toBeNone();
    });
  });
});
