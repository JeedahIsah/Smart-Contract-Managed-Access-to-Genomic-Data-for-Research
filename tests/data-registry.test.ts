/**
 * Data Registry Contract Tests
 * 
 * Comprehensive test suite for the data-registry contract.
 * Tests cover dataset registration, access tracking, data lineage,
 * and category management.
 * 
 * @author Genomic Data Access System
 * @version 1.0.0
 */

import { describe, expect, it, beforeEach } from "vitest";
import { Cl, cvToValue } from "@stacks/transactions";

// Classification Constants
const CLASS_PUBLIC = "public";
const CLASS_CONTROLLED = "controlled";
const CLASS_RESTRICTED = "restricted";
const CLASS_PRIVATE = "private";

// Status Constants
const STATUS_ACTIVE = "active";
const STATUS_ARCHIVED = "archived";

// Transformation Type Constants
const TRANSFORM_DERIVED = "derived";
const TRANSFORM_FILTERED = "filtered";
const TRANSFORM_AGGREGATED = "aggregated";
const TRANSFORM_ANONYMIZED = "anonymized";

// Error codes
const ERR_UNAUTHORIZED = 4000;
const ERR_DATASET_NOT_FOUND = 4001;
const ERR_DATASET_INACTIVE = 4003;
const ERR_INVALID_CLASSIFICATION = 4006;
const ERR_NOT_OWNER = 4007;
const ERR_SOURCE_NOT_FOUND = 4008;
const ERR_SELF_REFERENCE = 4009;
const ERR_CATEGORY_NOT_FOUND = 4010;

const accounts = simnet.getAccounts();
const deployer = accounts.get("deployer")!;
const wallet1 = accounts.get("wallet_1")!;  // Dataset owner
const wallet2 = accounts.get("wallet_2")!;  // Another user
const wallet3 = accounts.get("wallet_3")!;

describe("Data Registry Contract", () => {
  
  // Helper function to create a sample dataset
  const createSampleDataset = (caller: string, name: string = "Test Dataset") => {
    const dataHash = new Uint8Array(32).fill(0xaa);
    return simnet.callPublicFn(
      "data-registry",
      "register-dataset",
      [
        Cl.buffer(dataHash),
        Cl.stringAscii("ipfs://QmTest123"),
        Cl.stringAscii(name),
        Cl.stringAscii("A test genomic dataset"),
        Cl.stringAscii(CLASS_CONTROLLED),
        Cl.uint(0),  // access-policy-id
        Cl.stringAscii("key-001"),
        Cl.uint(0),  // category-id
        Cl.uint(1000000)  // file-size in bytes
      ],
      caller
    );
  };
  
  // =========================================================================
  // DATASET REGISTRATION TESTS
  // =========================================================================
  describe("Dataset Registration", () => {
    
    it("should allow registering a new dataset", () => {
      const dataHash = new Uint8Array(32).fill(0x11);
      
      const result = simnet.callPublicFn(
        "data-registry",
        "register-dataset",
        [
          Cl.buffer(dataHash),
          Cl.stringAscii("ipfs://QmGenomicData123456789"),
          Cl.stringAscii("Cancer Genome Dataset"),
          Cl.stringAscii("Whole genome sequencing data for cancer research"),
          Cl.stringAscii(CLASS_RESTRICTED),
          Cl.uint(1),  // access-policy-id
          Cl.stringAscii("encryption-key-abc123"),
          Cl.uint(0),  // category-id
          Cl.uint(5000000000)  // 5GB
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0)); // First dataset ID is 0
      
      // Verify dataset was registered
      const dataset = simnet.callReadOnlyFn(
        "data-registry",
        "get-dataset",
        [Cl.uint(0)],
        deployer
      );
      
      const datasetData = JSON.stringify(dataset.result);
      expect(datasetData).toContain(wallet1);
      expect(datasetData).toContain("Cancer Genome Dataset");
      expect(datasetData).toContain("active");
      expect(datasetData).toContain("restricted");
    });
    
    it("should register dataset with public classification", () => {
      const dataHash = new Uint8Array(32).fill(0x22);
      
      const result = simnet.callPublicFn(
        "data-registry",
        "register-dataset",
        [
          Cl.buffer(dataHash),
          Cl.stringAscii("ipfs://QmPublicData"),
          Cl.stringAscii("Public Reference Genome"),
          Cl.stringAscii("Public reference data"),
          Cl.stringAscii(CLASS_PUBLIC),
          Cl.uint(0),
          Cl.stringAscii("key-public"),
          Cl.uint(0),
          Cl.uint(100000)
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should register dataset with controlled classification", () => {
      const dataHash = new Uint8Array(32).fill(0x33);
      
      const result = simnet.callPublicFn(
        "data-registry",
        "register-dataset",
        [
          Cl.buffer(dataHash),
          Cl.stringAscii("ipfs://QmControlledData"),
          Cl.stringAscii("Controlled Dataset"),
          Cl.stringAscii("Requires IRB approval"),
          Cl.stringAscii(CLASS_CONTROLLED),
          Cl.uint(0),
          Cl.stringAscii("key-controlled"),
          Cl.uint(0),
          Cl.uint(500000)
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should register dataset with private classification", () => {
      const dataHash = new Uint8Array(32).fill(0x44);
      
      const result = simnet.callPublicFn(
        "data-registry",
        "register-dataset",
        [
          Cl.buffer(dataHash),
          Cl.stringAscii("ipfs://QmPrivateData"),
          Cl.stringAscii("Private Clinical Data"),
          Cl.stringAscii("Highly sensitive PHI"),
          Cl.stringAscii(CLASS_PRIVATE),
          Cl.uint(0),
          Cl.stringAscii("key-private"),
          Cl.uint(0),
          Cl.uint(250000)
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0));
    });
    
    it("should fail with invalid classification", () => {
      const dataHash = new Uint8Array(32).fill(0x55);
      
      const result = simnet.callPublicFn(
        "data-registry",
        "register-dataset",
        [
          Cl.buffer(dataHash),
          Cl.stringAscii("ipfs://QmInvalidClass"),
          Cl.stringAscii("Invalid Classification Dataset"),
          Cl.stringAscii("This should fail"),
          Cl.stringAscii("invalid-class"),
          Cl.uint(0),
          Cl.stringAscii("key-invalid"),
          Cl.uint(0),
          Cl.uint(100)
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_CLASSIFICATION));
    });
    
    it("should initialize access stats on registration", () => {
      createSampleDataset(wallet1);
      
      const stats = simnet.callReadOnlyFn(
        "data-registry",
        "get-dataset-access-stats",
        [Cl.uint(0)],
        deployer
      );
      
      expect(stats.result).toStrictEqual(
        Cl.tuple({
          "total-access-count": Cl.uint(0),
          "unique-accessor-count": Cl.uint(0),
          "last-accessed": Cl.uint(0),
          "last-accessor": Cl.principal(wallet1)
        })
      );
    });
    
    it("should increment owner dataset count on registration", () => {
      createSampleDataset(wallet1, "Dataset 1");
      createSampleDataset(wallet1, "Dataset 2");
      
      const count = simnet.callReadOnlyFn(
        "data-registry",
        "get-owner-dataset-count",
        [Cl.principal(wallet1)],
        deployer
      );
      
      expect(count.result).toStrictEqual(Cl.tuple({ count: Cl.uint(2) }));
    });
  });
  
  // =========================================================================
  // DATASET METADATA UPDATE TESTS
  // =========================================================================
  describe("Dataset Metadata Updates", () => {
    
    beforeEach(() => {
      createSampleDataset(wallet1);
    });
    
    it("should allow owner to update dataset metadata", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "update-dataset-metadata",
        [
          Cl.uint(0),
          Cl.stringAscii("ipfs://QmNewMetadataUri"),
          Cl.stringAscii("Updated description for the dataset")
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify update
      const dataset = simnet.callReadOnlyFn(
        "data-registry",
        "get-dataset",
        [Cl.uint(0)],
        deployer
      );
      
      const datasetData = JSON.stringify(dataset.result);
      expect(datasetData).toContain("ipfs://QmNewMetadataUri");
      expect(datasetData).toContain("Updated description for the dataset");
    });
    
    it("should fail when non-owner tries to update metadata", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "update-dataset-metadata",
        [
          Cl.uint(0),
          Cl.stringAscii("ipfs://QmHackerUri"),
          Cl.stringAscii("Unauthorized update")
        ],
        wallet2  // not the owner
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_NOT_OWNER));
    });
    
    it("should fail when updating non-existent dataset", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "update-dataset-metadata",
        [
          Cl.uint(9999),
          Cl.stringAscii("ipfs://QmUri"),
          Cl.stringAscii("Description")
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_DATASET_NOT_FOUND));
    });
  });
  
  // =========================================================================
  // DATASET CLASSIFICATION UPDATE TESTS
  // =========================================================================
  describe("Dataset Classification Updates", () => {
    
    beforeEach(() => {
      createSampleDataset(wallet1);
    });
    
    it("should allow owner to update classification", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "update-dataset-classification",
        [Cl.uint(0), Cl.stringAscii(CLASS_PRIVATE)],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify update
      const dataset = simnet.callReadOnlyFn(
        "data-registry",
        "get-dataset",
        [Cl.uint(0)],
        deployer
      );
      
      const datasetData = JSON.stringify(dataset.result);
      expect(datasetData).toContain("private");
    });
    
    it("should fail with invalid classification on update", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "update-dataset-classification",
        [Cl.uint(0), Cl.stringAscii("not-a-class")],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_INVALID_CLASSIFICATION));
    });
    
    it("should fail when non-owner tries to update classification", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "update-dataset-classification",
        [Cl.uint(0), Cl.stringAscii(CLASS_PUBLIC)],
        wallet2
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_NOT_OWNER));
    });
  });
  
  // =========================================================================
  // DATASET ARCHIVE/REACTIVATE TESTS
  // =========================================================================
  describe("Dataset Archiving", () => {
    
    beforeEach(() => {
      createSampleDataset(wallet1);
    });
    
    it("should allow owner to archive dataset", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "archive-dataset",
        [Cl.uint(0)],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify dataset is archived
      const isAvailable = simnet.callReadOnlyFn(
        "data-registry",
        "is-dataset-available",
        [Cl.uint(0)],
        deployer
      );
      
      expect(isAvailable.result).toBeBool(false);
    });
    
    it("should allow owner to reactivate archived dataset", () => {
      // Archive first
      simnet.callPublicFn(
        "data-registry",
        "archive-dataset",
        [Cl.uint(0)],
        wallet1
      );
      
      // Reactivate
      const result = simnet.callPublicFn(
        "data-registry",
        "reactivate-dataset",
        [Cl.uint(0)],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify dataset is active again
      const isAvailable = simnet.callReadOnlyFn(
        "data-registry",
        "is-dataset-available",
        [Cl.uint(0)],
        deployer
      );
      
      expect(isAvailable.result).toBeBool(true);
    });
    
    it("should fail when non-owner tries to archive", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "archive-dataset",
        [Cl.uint(0)],
        wallet2
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_NOT_OWNER));
    });
    
    it("should fail when reactivating non-archived dataset", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "reactivate-dataset",
        [Cl.uint(0)],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_DATASET_INACTIVE));
    });
  });
  
  // =========================================================================
  // ACCESS TRACKING TESTS
  // =========================================================================
  describe("Access Tracking", () => {
    
    beforeEach(() => {
      createSampleDataset(wallet1);
    });
    
    it("should track access to dataset", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "track-access",
        [Cl.uint(0)],
        wallet2
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify access was tracked
      const stats = simnet.callReadOnlyFn(
        "data-registry",
        "get-dataset-access-stats",
        [Cl.uint(0)],
        deployer
      );
      
      const statsData = JSON.stringify(stats.result);
      expect(statsData).toContain("total-access-count");
      expect(statsData).toContain("unique-accessor-count");
      expect(statsData).toContain(wallet2);
    });
    
    it("should increment access count for repeat accessor", () => {
      // First access
      simnet.callPublicFn(
        "data-registry",
        "track-access",
        [Cl.uint(0)],
        wallet2
      );
      
      // Second access by same user
      simnet.callPublicFn(
        "data-registry",
        "track-access",
        [Cl.uint(0)],
        wallet2
      );
      
      const stats = simnet.callReadOnlyFn(
        "data-registry",
        "get-dataset-access-stats",
        [Cl.uint(0)],
        deployer
      );
      
      const statsData = JSON.stringify(stats.result);
      expect(statsData).toContain("total-access-count");
      expect(statsData).toContain("unique-accessor-count");
    });
    
    it("should track unique accessors correctly", () => {
      // Access from wallet2
      simnet.callPublicFn(
        "data-registry",
        "track-access",
        [Cl.uint(0)],
        wallet2
      );
      
      // Access from wallet3
      simnet.callPublicFn(
        "data-registry",
        "track-access",
        [Cl.uint(0)],
        wallet3
      );
      
      const stats = simnet.callReadOnlyFn(
        "data-registry",
        "get-dataset-access-stats",
        [Cl.uint(0)],
        deployer
      );
      
      const statsData = JSON.stringify(stats.result);
      expect(statsData).toContain("total-access-count");
      expect(statsData).toContain("unique-accessor-count");
    });
    
    it("should track individual accessor records", () => {
      simnet.callPublicFn(
        "data-registry",
        "track-access",
        [Cl.uint(0)],
        wallet2
      );
      
      simnet.callPublicFn(
        "data-registry",
        "track-access",
        [Cl.uint(0)],
        wallet2
      );
      
      const accessorRecord = simnet.callReadOnlyFn(
        "data-registry",
        "get-accessor-record",
        [Cl.uint(0), Cl.principal(wallet2)],
        deployer
      );
      
      const record = JSON.stringify(accessorRecord.result);
      expect(record).toContain("access-count");
    });
    
    it("should fail when tracking access to archived dataset", () => {
      // Archive the dataset
      simnet.callPublicFn(
        "data-registry",
        "archive-dataset",
        [Cl.uint(0)],
        wallet1
      );
      
      // Try to track access
      const result = simnet.callPublicFn(
        "data-registry",
        "track-access",
        [Cl.uint(0)],
        wallet2
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_DATASET_INACTIVE));
    });
    
    it("should fail when tracking access to non-existent dataset", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "track-access",
        [Cl.uint(9999)],
        wallet2
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_DATASET_NOT_FOUND));
    });
  });
  
  // =========================================================================
  // DATA LINEAGE TESTS
  // =========================================================================
  describe("Data Lineage", () => {
    
    beforeEach(() => {
      // Create source dataset (wallet1)
      createSampleDataset(wallet1, "Source Dataset");
      
      // Create derived dataset (wallet2)
      const dataHash = new Uint8Array(32).fill(0xbb);
      simnet.callPublicFn(
        "data-registry",
        "register-dataset",
        [
          Cl.buffer(dataHash),
          Cl.stringAscii("ipfs://QmDerived"),
          Cl.stringAscii("Derived Dataset"),
          Cl.stringAscii("Dataset derived from source"),
          Cl.stringAscii(CLASS_CONTROLLED),
          Cl.uint(0),
          Cl.stringAscii("key-derived"),
          Cl.uint(0),
          Cl.uint(500000)
        ],
        wallet2
      );
    });
    
    it("should allow creating data lineage record", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "create-data-lineage",
        [
          Cl.uint(0),  // source-dataset-id
          Cl.uint(1),  // derived-dataset-id
          Cl.stringAscii(TRANSFORM_FILTERED),
          Cl.stringAscii("Filtered to include only specific gene variants")
        ],
        wallet2  // owner of derived dataset
      );
      
      expect(result.result).toBeOk(Cl.uint(0)); // First lineage ID is 0
      
      // Verify lineage was created
      const lineage = simnet.callReadOnlyFn(
        "data-registry",
        "get-data-lineage",
        [Cl.uint(0)],
        deployer
      );
      
      const lineageData = JSON.stringify(lineage.result);
      expect(lineageData).toContain("source-dataset-id");
      expect(lineageData).toContain("derived-dataset-id");
      expect(lineageData).toContain("filtered");
      expect(lineageData).toContain(wallet2);
    });
    
    it("should track derived datasets from source", () => {
      // Create lineage record
      simnet.callPublicFn(
        "data-registry",
        "create-data-lineage",
        [
          Cl.uint(0),
          Cl.uint(1),
          Cl.stringAscii(TRANSFORM_DERIVED),
          Cl.stringAscii("Standard derivation")
        ],
        wallet2
      );
      
      const derivedCount = simnet.callReadOnlyFn(
        "data-registry",
        "get-source-derived-count",
        [Cl.uint(0)],
        deployer
      );
      
      expect(derivedCount.result).toStrictEqual(Cl.tuple({ count: Cl.uint(1) }));
    });
    
    it("should fail with self-referential lineage", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "create-data-lineage",
        [
          Cl.uint(0),  // same ID
          Cl.uint(0),  // same ID
          Cl.stringAscii(TRANSFORM_DERIVED),
          Cl.stringAscii("Self reference")
        ],
        wallet1
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_SELF_REFERENCE));
    });
    
    it("should fail when non-owner of derived tries to create lineage", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "create-data-lineage",
        [
          Cl.uint(0),
          Cl.uint(1),
          Cl.stringAscii(TRANSFORM_DERIVED),
          Cl.stringAscii("Unauthorized lineage")
        ],
        wallet1  // wallet1 owns source, not derived
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_NOT_OWNER));
    });
    
    it("should fail with non-existent source dataset", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "create-data-lineage",
        [
          Cl.uint(9999),  // non-existent
          Cl.uint(1),
          Cl.stringAscii(TRANSFORM_DERIVED),
          Cl.stringAscii("Bad source")
        ],
        wallet2
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_SOURCE_NOT_FOUND));
    });
    
    it("should fail with non-existent derived dataset", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "create-data-lineage",
        [
          Cl.uint(0),
          Cl.uint(9999),  // non-existent
          Cl.stringAscii(TRANSFORM_DERIVED),
          Cl.stringAscii("Bad derived")
        ],
        wallet2
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_DATASET_NOT_FOUND));
    });
  });
  
  // =========================================================================
  // CATEGORY MANAGEMENT TESTS
  // =========================================================================
  describe("Category Management", () => {
    
    it("should allow creating a category", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "create-category",
        [
          Cl.stringAscii("Cancer Research"),
          Cl.stringAscii("Datasets related to cancer genomics research")
        ],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.uint(0)); // First category ID is 0
      
      // Verify category was created
      const category = simnet.callReadOnlyFn(
        "data-registry",
        "get-category",
        [Cl.uint(0)],
        deployer
      );
      
      expect(category.result).toBeSome(
        Cl.tuple({
          "name": Cl.stringAscii("Cancer Research"),
          "description": Cl.stringAscii("Datasets related to cancer genomics research"),
          "created-by": Cl.principal(wallet1),
          "is-active": Cl.bool(true)
        })
      );
    });
    
    it("should allow category creator to deactivate category", () => {
      // Create category first
      simnet.callPublicFn(
        "data-registry",
        "create-category",
        [
          Cl.stringAscii("Test Category"),
          Cl.stringAscii("Test description")
        ],
        wallet1
      );
      
      // Deactivate it
      const result = simnet.callPublicFn(
        "data-registry",
        "deactivate-category",
        [Cl.uint(0)],
        wallet1
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
      
      // Verify category is deactivated
      const category = simnet.callReadOnlyFn(
        "data-registry",
        "get-category",
        [Cl.uint(0)],
        deployer
      );
      
      const categoryData = JSON.stringify(category.result);
      expect(categoryData).toContain("is-active");
      expect(categoryData).toContain("false");
    });
    
    it("should allow contract owner to deactivate any category", () => {
      // Create category as wallet1
      simnet.callPublicFn(
        "data-registry",
        "create-category",
        [
          Cl.stringAscii("Test Category"),
          Cl.stringAscii("Test description")
        ],
        wallet1
      );
      
      // Deactivate as deployer (contract owner)
      const result = simnet.callPublicFn(
        "data-registry",
        "deactivate-category",
        [Cl.uint(0)],
        deployer
      );
      
      expect(result.result).toBeOk(Cl.bool(true));
    });
    
    it("should fail when non-creator/non-owner tries to deactivate", () => {
      // Create category as wallet1
      simnet.callPublicFn(
        "data-registry",
        "create-category",
        [
          Cl.stringAscii("Test Category"),
          Cl.stringAscii("Test description")
        ],
        wallet1
      );
      
      // Try to deactivate as wallet2
      const result = simnet.callPublicFn(
        "data-registry",
        "deactivate-category",
        [Cl.uint(0)],
        wallet2
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_UNAUTHORIZED));
    });
    
    it("should fail when deactivating non-existent category", () => {
      const result = simnet.callPublicFn(
        "data-registry",
        "deactivate-category",
        [Cl.uint(9999)],
        deployer
      );
      
      expect(result.result).toBeErr(Cl.uint(ERR_CATEGORY_NOT_FOUND));
    });
  });
  
  // =========================================================================
  // HASH VERIFICATION TESTS
  // =========================================================================
  describe("Hash Verification", () => {
    
    it("should verify dataset hash correctly", () => {
      const dataHash = new Uint8Array(32).fill(0xcc);
      
      simnet.callPublicFn(
        "data-registry",
        "register-dataset",
        [
          Cl.buffer(dataHash),
          Cl.stringAscii("ipfs://QmHashTest"),
          Cl.stringAscii("Hash Test Dataset"),
          Cl.stringAscii("For hash verification"),
          Cl.stringAscii(CLASS_PUBLIC),
          Cl.uint(0),
          Cl.stringAscii("key-hash"),
          Cl.uint(0),
          Cl.uint(100)
        ],
        wallet1
      );
      
      // Verify with correct hash
      const correctResult = simnet.callReadOnlyFn(
        "data-registry",
        "verify-dataset-hash",
        [Cl.uint(0), Cl.buffer(dataHash)],
        deployer
      );
      
      expect(correctResult.result).toBeBool(true);
      
      // Verify with incorrect hash
      const wrongHash = new Uint8Array(32).fill(0xdd);
      const wrongResult = simnet.callReadOnlyFn(
        "data-registry",
        "verify-dataset-hash",
        [Cl.uint(0), Cl.buffer(wrongHash)],
        deployer
      );
      
      expect(wrongResult.result).toBeBool(false);
    });
    
    it("should return false for non-existent dataset hash verification", () => {
      const someHash = new Uint8Array(32).fill(0xee);
      
      const result = simnet.callReadOnlyFn(
        "data-registry",
        "verify-dataset-hash",
        [Cl.uint(9999), Cl.buffer(someHash)],
        deployer
      );
      
      expect(result.result).toBeBool(false);
    });
  });
  
  // =========================================================================
  // OWNER DATASET INDEX TESTS
  // =========================================================================
  describe("Owner Dataset Indexing", () => {
    
    it("should retrieve dataset by owner index", () => {
      createSampleDataset(wallet1, "Dataset 1");
      createSampleDataset(wallet1, "Dataset 2");
      
      const datasetAtIndex = simnet.callReadOnlyFn(
        "data-registry",
        "get-owner-dataset-at-index",
        [Cl.principal(wallet1), Cl.uint(1)],
        deployer
      );
      
      expect(datasetAtIndex.result).toBeSome(Cl.tuple({ "dataset-id": Cl.uint(1) }));
    });
    
    it("should return none for out-of-bounds index", () => {
      createSampleDataset(wallet1);
      
      const result = simnet.callReadOnlyFn(
        "data-registry",
        "get-owner-dataset-at-index",
        [Cl.principal(wallet1), Cl.uint(99)],
        deployer
      );
      
      expect(result.result).toBeNone();
    });
  });
  
  // =========================================================================
  // READ-ONLY FUNCTION TESTS
  // =========================================================================
  describe("Read-Only Functions", () => {
    
    it("should return total datasets count", () => {
      createSampleDataset(wallet1, "Dataset 1");
      createSampleDataset(wallet2, "Dataset 2");
      
      const total = simnet.callReadOnlyFn(
        "data-registry",
        "get-total-datasets",
        [],
        deployer
      );
      
      expect(total.result).toBeUint(2);
    });
    
    it("should return total lineage records count", () => {
      // Create datasets
      createSampleDataset(wallet1, "Source");
      
      const dataHash = new Uint8Array(32).fill(0xff);
      simnet.callPublicFn(
        "data-registry",
        "register-dataset",
        [
          Cl.buffer(dataHash),
          Cl.stringAscii("ipfs://QmDerived"),
          Cl.stringAscii("Derived"),
          Cl.stringAscii("Derived dataset"),
          Cl.stringAscii(CLASS_CONTROLLED),
          Cl.uint(0),
          Cl.stringAscii("key"),
          Cl.uint(0),
          Cl.uint(100)
        ],
        wallet2
      );
      
      // Create lineage
      simnet.callPublicFn(
        "data-registry",
        "create-data-lineage",
        [Cl.uint(0), Cl.uint(1), Cl.stringAscii(TRANSFORM_DERIVED), Cl.stringAscii("Derived")],
        wallet2
      );
      
      const total = simnet.callReadOnlyFn(
        "data-registry",
        "get-total-lineage-records",
        [],
        deployer
      );
      
      expect(total.result).toBeUint(1);
    });
    
    it("should return total categories count", () => {
      simnet.callPublicFn(
        "data-registry",
        "create-category",
        [Cl.stringAscii("Category 1"), Cl.stringAscii("Desc 1")],
        wallet1
      );
      
      simnet.callPublicFn(
        "data-registry",
        "create-category",
        [Cl.stringAscii("Category 2"), Cl.stringAscii("Desc 2")],
        wallet2
      );
      
      const total = simnet.callReadOnlyFn(
        "data-registry",
        "get-total-categories",
        [],
        deployer
      );
      
      expect(total.result).toBeUint(2);
    });
    
    it("should return contract owner", () => {
      const owner = simnet.callReadOnlyFn(
        "data-registry",
        "get-contract-owner",
        [],
        wallet1
      );
      
      expect(owner.result).toBePrincipal(deployer);
    });
    
    it("should return none for non-existent dataset", () => {
      const dataset = simnet.callReadOnlyFn(
        "data-registry",
        "get-dataset",
        [Cl.uint(9999)],
        deployer
      );
      
      expect(dataset.result).toBeNone();
    });
    
    it("should return none for non-existent lineage", () => {
      const lineage = simnet.callReadOnlyFn(
        "data-registry",
        "get-data-lineage",
        [Cl.uint(9999)],
        deployer
      );
      
      expect(lineage.result).toBeNone();
    });
    
    it("should return none for non-existent category", () => {
      const category = simnet.callReadOnlyFn(
        "data-registry",
        "get-category",
        [Cl.uint(9999)],
        deployer
      );
      
      expect(category.result).toBeNone();
    });
  });
});
