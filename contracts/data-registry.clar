;; ============================================================================
;; DATA REGISTRY CONTRACT
;; ============================================================================
;; Purpose: Register and manage genomic datasets with metadata, access tracking,
;;          and data lineage for research reproducibility.
;;
;; Features:
;;   - Dataset registration with hash verification
;;   - Metadata management (stored off-chain, referenced on-chain)
;;   - Access counting and tracking for compliance
;;   - Data lineage tracking for research reproducibility
;;   - Integration with access control system
;;
;; Author: Genomic Data Access System
;; Version: 1.0.0
;; Compliance: NIH GDS Policy, HIPAA Data Management
;; ============================================================================

;; ============================================================================
;; CONSTANTS & ERROR CODES
;; ============================================================================

;; Contract owner (deployer)
(define-constant CONTRACT_OWNER tx-sender)

;; Dataset Status Constants
(define-constant STATUS_ACTIVE "active")
(define-constant STATUS_ARCHIVED "archived")
(define-constant STATUS_PENDING "pending")
(define-constant STATUS_REMOVED "removed")

;; Transformation Type Constants
(define-constant TRANSFORM_DERIVED "derived")
(define-constant TRANSFORM_FILTERED "filtered")
(define-constant TRANSFORM_AGGREGATED "aggregated")
(define-constant TRANSFORM_ANONYMIZED "anonymized")

;; Data Classification Constants
(define-constant CLASS_PUBLIC "public")
(define-constant CLASS_CONTROLLED "controlled")
(define-constant CLASS_RESTRICTED "restricted")
(define-constant CLASS_PRIVATE "private")

;; Error Codes
(define-constant ERR_UNAUTHORIZED (err u4000))
(define-constant ERR_DATASET_NOT_FOUND (err u4001))
(define-constant ERR_DATASET_EXISTS (err u4002))
(define-constant ERR_DATASET_INACTIVE (err u4003))
(define-constant ERR_INVALID_HASH (err u4004))
(define-constant ERR_LINEAGE_NOT_FOUND (err u4005))
(define-constant ERR_INVALID_CLASSIFICATION (err u4006))
(define-constant ERR_NOT_OWNER (err u4007))
(define-constant ERR_SOURCE_NOT_FOUND (err u4008))
(define-constant ERR_SELF_REFERENCE (err u4009))
(define-constant ERR_CATEGORY_NOT_FOUND (err u4010))

;; ============================================================================
;; DATA MAPS & VARIABLES
;; ============================================================================

;; Counters for generating unique IDs
(define-data-var dataset-id-nonce uint u0)
(define-data-var lineage-id-nonce uint u0)
(define-data-var category-id-nonce uint u0)

;; Dataset registry mapping
;; Stores registered genomic datasets with metadata references
(define-map datasets
  { dataset-id: uint }
  {
    owner: principal,
    data-hash: (buff 32),
    metadata-uri: (string-ascii 256),
    name: (string-ascii 100),
    description: (string-ascii 256),
    created-at: uint,
    updated-at: uint,
    status: (string-ascii 20),
    classification: (string-ascii 20),
    access-policy-id: uint,
    encryption-key-id: (string-ascii 64),
    category-id: uint,
    file-size: uint
  }
)

;; Dataset access counters
;; Tracks access statistics for compliance and analytics
(define-map dataset-access-stats
  { dataset-id: uint }
  { 
    total-access-count: uint, 
    unique-accessor-count: uint,
    last-accessed: uint,
    last-accessor: principal
  }
)

;; Track unique accessors per dataset
(define-map dataset-accessors
  { dataset-id: uint, accessor: principal }
  { first-access: uint, last-access: uint, access-count: uint }
)

;; Data lineage tracking
;; Records relationships between source and derived datasets
(define-map data-lineage
  { lineage-id: uint }
  {
    source-dataset-id: uint,
    derived-dataset-id: uint,
    transformation-type: (string-ascii 50),
    transformation-details: (string-ascii 256),
    created-at: uint,
    created-by: principal
  }
)

;; Dataset categories for organization
(define-map dataset-categories
  { category-id: uint }
  {
    name: (string-ascii 100),
    description: (string-ascii 256),
    created-by: principal,
    is-active: bool
  }
)

;; Owner's datasets index
(define-map owner-datasets
  { owner: principal, index: uint }
  { dataset-id: uint }
)

;; Owner dataset count
(define-map owner-dataset-count
  { owner: principal }
  { count: uint }
)

;; Dataset lineage index (for derived datasets)
(define-map derived-from-source
  { source-dataset-id: uint, index: uint }
  { lineage-id: uint }
)

;; Count of derived datasets from source
(define-map source-derived-count
  { source-dataset-id: uint }
  { count: uint }
)

;; ============================================================================
;; PRIVATE FUNCTIONS
;; ============================================================================

;; Generate next dataset ID
(define-private (get-next-dataset-id)
  (let ((current-id (var-get dataset-id-nonce)))
    (var-set dataset-id-nonce (+ current-id u1))
    current-id
  )
)

;; Generate next lineage ID
(define-private (get-next-lineage-id)
  (let ((current-id (var-get lineage-id-nonce)))
    (var-set lineage-id-nonce (+ current-id u1))
    current-id
  )
)

;; Generate next category ID
(define-private (get-next-category-id)
  (let ((current-id (var-get category-id-nonce)))
    (var-set category-id-nonce (+ current-id u1))
    current-id
  )
)

;; Check if classification is valid
(define-private (is-valid-classification (classification (string-ascii 20)))
  (or 
    (is-eq classification CLASS_PUBLIC)
    (or 
      (is-eq classification CLASS_CONTROLLED)
      (or 
        (is-eq classification CLASS_RESTRICTED)
        (is-eq classification CLASS_PRIVATE)
      )
    )
  )
)

;; Check if dataset is active
(define-private (is-dataset-active (dataset-id uint))
  (match (map-get? datasets { dataset-id: dataset-id })
    dataset (is-eq (get status dataset) STATUS_ACTIVE)
    false
  )
)

;; Index dataset by owner
(define-private (index-dataset-by-owner (owner principal) (dataset-id uint))
  (let (
    (current-count (default-to { count: u0 } (map-get? owner-dataset-count { owner: owner })))
    (new-index (get count current-count))
  )
    ;; Add to index
    (map-set owner-datasets
      { owner: owner, index: new-index }
      { dataset-id: dataset-id }
    )
    ;; Increment count
    (map-set owner-dataset-count
      { owner: owner }
      { count: (+ new-index u1) }
    )
  )
)

;; Index lineage by source dataset
(define-private (index-lineage-by-source (source-dataset-id uint) (lineage-id uint))
  (let (
    (current-count (default-to { count: u0 } (map-get? source-derived-count { source-dataset-id: source-dataset-id })))
    (new-index (get count current-count))
  )
    ;; Add to index
    (map-set derived-from-source
      { source-dataset-id: source-dataset-id, index: new-index }
      { lineage-id: lineage-id }
    )
    ;; Increment count
    (map-set source-derived-count
      { source-dataset-id: source-dataset-id }
      { count: (+ new-index u1) }
    )
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - DATASET MANAGEMENT
;; ============================================================================

;; Register a new dataset
;; @param data-hash: SHA-256 hash of the dataset for verification
;; @param metadata-uri: URI pointing to off-chain metadata (IPFS, etc.)
;; @param name: Human-readable dataset name
;; @param description: Dataset description
;; @param classification: Data classification level
;; @param access-policy-id: ID of the access policy governing this dataset
;; @param encryption-key-id: ID of the encryption key used
;; @param category-id: Category ID for organization
;; @param file-size: Size of the dataset in bytes
;; @returns: (ok dataset-id) on success, error on failure
(define-public (register-dataset 
  (data-hash (buff 32))
  (metadata-uri (string-ascii 256))
  (name (string-ascii 100))
  (description (string-ascii 256))
  (classification (string-ascii 20))
  (access-policy-id uint)
  (encryption-key-id (string-ascii 64))
  (category-id uint)
  (file-size uint)
)
  (let (
    (caller tx-sender)
    (dataset-id (get-next-dataset-id))
  )
    ;; Validate classification
    (asserts! (is-valid-classification classification) ERR_INVALID_CLASSIFICATION)
    
    ;; Create dataset record
    (map-set datasets
      { dataset-id: dataset-id }
      {
        owner: caller,
        data-hash: data-hash,
        metadata-uri: metadata-uri,
        name: name,
        description: description,
        created-at: stacks-block-height,
        updated-at: stacks-block-height,
        status: STATUS_ACTIVE,
        classification: classification,
        access-policy-id: access-policy-id,
        encryption-key-id: encryption-key-id,
        category-id: category-id,
        file-size: file-size
      }
    )
    
    ;; Initialize access stats
    (map-set dataset-access-stats
      { dataset-id: dataset-id }
      { 
        total-access-count: u0, 
        unique-accessor-count: u0,
        last-accessed: u0,
        last-accessor: caller
      }
    )
    
    ;; Index by owner
    (index-dataset-by-owner caller dataset-id)
    
    (ok dataset-id)
  )
)

;; Update dataset metadata
;; @param dataset-id: ID of the dataset to update
;; @param new-metadata-uri: New metadata URI
;; @param new-description: New description
;; @returns: (ok true) on success, error on failure
(define-public (update-dataset-metadata 
  (dataset-id uint)
  (new-metadata-uri (string-ascii 256))
  (new-description (string-ascii 256))
)
  (let (
    (caller tx-sender)
    (dataset (unwrap! (map-get? datasets { dataset-id: dataset-id }) ERR_DATASET_NOT_FOUND))
  )
    ;; Only owner can update
    (asserts! (is-eq caller (get owner dataset)) ERR_NOT_OWNER)
    
    ;; Dataset must be active
    (asserts! (is-eq (get status dataset) STATUS_ACTIVE) ERR_DATASET_INACTIVE)
    
    ;; Update metadata
    (map-set datasets
      { dataset-id: dataset-id }
      (merge dataset {
        metadata-uri: new-metadata-uri,
        description: new-description,
        updated-at: stacks-block-height
      })
    )
    
    (ok true)
  )
)

;; Update dataset classification
;; @param dataset-id: ID of the dataset
;; @param new-classification: New classification level
;; @returns: (ok true) on success, error on failure
(define-public (update-dataset-classification 
  (dataset-id uint)
  (new-classification (string-ascii 20))
)
  (let (
    (caller tx-sender)
    (dataset (unwrap! (map-get? datasets { dataset-id: dataset-id }) ERR_DATASET_NOT_FOUND))
  )
    ;; Only owner can update
    (asserts! (is-eq caller (get owner dataset)) ERR_NOT_OWNER)
    
    ;; Validate classification
    (asserts! (is-valid-classification new-classification) ERR_INVALID_CLASSIFICATION)
    
    ;; Update classification
    (map-set datasets
      { dataset-id: dataset-id }
      (merge dataset {
        classification: new-classification,
        updated-at: stacks-block-height
      })
    )
    
    (ok true)
  )
)

;; Archive a dataset
;; @param dataset-id: ID of the dataset to archive
;; @returns: (ok true) on success, error on failure
(define-public (archive-dataset (dataset-id uint))
  (let (
    (caller tx-sender)
    (dataset (unwrap! (map-get? datasets { dataset-id: dataset-id }) ERR_DATASET_NOT_FOUND))
  )
    ;; Only owner can archive
    (asserts! (is-eq caller (get owner dataset)) ERR_NOT_OWNER)
    
    ;; Update status to archived
    (map-set datasets
      { dataset-id: dataset-id }
      (merge dataset {
        status: STATUS_ARCHIVED,
        updated-at: stacks-block-height
      })
    )
    
    (ok true)
  )
)

;; Reactivate an archived dataset
;; @param dataset-id: ID of the dataset to reactivate
;; @returns: (ok true) on success, error on failure
(define-public (reactivate-dataset (dataset-id uint))
  (let (
    (caller tx-sender)
    (dataset (unwrap! (map-get? datasets { dataset-id: dataset-id }) ERR_DATASET_NOT_FOUND))
  )
    ;; Only owner can reactivate
    (asserts! (is-eq caller (get owner dataset)) ERR_NOT_OWNER)
    
    ;; Must be archived to reactivate
    (asserts! (is-eq (get status dataset) STATUS_ARCHIVED) ERR_DATASET_INACTIVE)
    
    ;; Update status to active
    (map-set datasets
      { dataset-id: dataset-id }
      (merge dataset {
        status: STATUS_ACTIVE,
        updated-at: stacks-block-height
      })
    )
    
    (ok true)
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - ACCESS TRACKING
;; ============================================================================

;; Track an access event for a dataset
;; @param dataset-id: ID of the dataset being accessed
;; @returns: (ok true) on success, error on failure
(define-public (track-access (dataset-id uint))
  (let (
    (caller tx-sender)
    (dataset (unwrap! (map-get? datasets { dataset-id: dataset-id }) ERR_DATASET_NOT_FOUND))
    (current-stats (default-to 
      { total-access-count: u0, unique-accessor-count: u0, last-accessed: u0, last-accessor: caller }
      (map-get? dataset-access-stats { dataset-id: dataset-id })
    ))
    (accessor-record (map-get? dataset-accessors { dataset-id: dataset-id, accessor: caller }))
  )
    ;; Dataset must be active
    (asserts! (is-eq (get status dataset) STATUS_ACTIVE) ERR_DATASET_INACTIVE)
    
    ;; Update overall stats
    (map-set dataset-access-stats
      { dataset-id: dataset-id }
      {
        total-access-count: (+ (get total-access-count current-stats) u1),
        unique-accessor-count: (if (is-none accessor-record)
          (+ (get unique-accessor-count current-stats) u1)
          (get unique-accessor-count current-stats)
        ),
        last-accessed: stacks-block-height,
        last-accessor: caller
      }
    )
    
    ;; Update accessor-specific record
    (match accessor-record
      existing (map-set dataset-accessors
        { dataset-id: dataset-id, accessor: caller }
        {
          first-access: (get first-access existing),
          last-access: stacks-block-height,
          access-count: (+ (get access-count existing) u1)
        }
      )
      (map-set dataset-accessors
        { dataset-id: dataset-id, accessor: caller }
        {
          first-access: stacks-block-height,
          last-access: stacks-block-height,
          access-count: u1
        }
      )
    )
    
    (ok true)
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - DATA LINEAGE
;; ============================================================================

;; Create a data lineage record (track dataset derivation)
;; @param source-dataset-id: ID of the source dataset
;; @param derived-dataset-id: ID of the derived dataset
;; @param transformation-type: Type of transformation applied
;; @param transformation-details: Details about the transformation
;; @returns: (ok lineage-id) on success, error on failure
(define-public (create-data-lineage 
  (source-dataset-id uint)
  (derived-dataset-id uint)
  (transformation-type (string-ascii 50))
  (transformation-details (string-ascii 256))
)
  (let (
    (caller tx-sender)
    (lineage-id (get-next-lineage-id))
    (source-dataset (unwrap! (map-get? datasets { dataset-id: source-dataset-id }) ERR_SOURCE_NOT_FOUND))
    (derived-dataset (unwrap! (map-get? datasets { dataset-id: derived-dataset-id }) ERR_DATASET_NOT_FOUND))
  )
    ;; Cannot create self-referential lineage
    (asserts! (not (is-eq source-dataset-id derived-dataset-id)) ERR_SELF_REFERENCE)
    
    ;; Caller must own the derived dataset
    (asserts! (is-eq caller (get owner derived-dataset)) ERR_NOT_OWNER)
    
    ;; Create lineage record
    (map-set data-lineage
      { lineage-id: lineage-id }
      {
        source-dataset-id: source-dataset-id,
        derived-dataset-id: derived-dataset-id,
        transformation-type: transformation-type,
        transformation-details: transformation-details,
        created-at: stacks-block-height,
        created-by: caller
      }
    )
    
    ;; Index by source dataset
    (index-lineage-by-source source-dataset-id lineage-id)
    
    (ok lineage-id)
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - CATEGORIES
;; ============================================================================

;; Create a new dataset category
;; @param name: Category name
;; @param description: Category description
;; @returns: (ok category-id) on success
(define-public (create-category 
  (name (string-ascii 100))
  (description (string-ascii 256))
)
  (let (
    (caller tx-sender)
    (category-id (get-next-category-id))
  )
    (map-set dataset-categories
      { category-id: category-id }
      {
        name: name,
        description: description,
        created-by: caller,
        is-active: true
      }
    )
    
    (ok category-id)
  )
)

;; Deactivate a category
;; @param category-id: ID of the category to deactivate
;; @returns: (ok true) on success, error on failure
(define-public (deactivate-category (category-id uint))
  (let (
    (caller tx-sender)
    (category (unwrap! (map-get? dataset-categories { category-id: category-id }) ERR_CATEGORY_NOT_FOUND))
  )
    ;; Only creator or contract owner can deactivate
    (asserts! (or 
      (is-eq caller (get created-by category))
      (is-eq caller CONTRACT_OWNER)
    ) ERR_UNAUTHORIZED)
    
    (map-set dataset-categories
      { category-id: category-id }
      (merge category { is-active: false })
    )
    
    (ok true)
  )
)

;; ============================================================================
;; READ-ONLY FUNCTIONS
;; ============================================================================

;; Get dataset by ID
;; @param dataset-id: ID of the dataset
;; @returns: Dataset data or none
(define-read-only (get-dataset (dataset-id uint))
  (map-get? datasets { dataset-id: dataset-id })
)

;; Get dataset access statistics
;; @param dataset-id: ID of the dataset
;; @returns: Access stats or default zeros
(define-read-only (get-dataset-access-stats (dataset-id uint))
  (default-to 
    { total-access-count: u0, unique-accessor-count: u0, last-accessed: u0, last-accessor: CONTRACT_OWNER }
    (map-get? dataset-access-stats { dataset-id: dataset-id })
  )
)

;; Get accessor's record for a dataset
;; @param dataset-id: ID of the dataset
;; @param accessor: Principal who accessed
;; @returns: Accessor record or none
(define-read-only (get-accessor-record (dataset-id uint) (accessor principal))
  (map-get? dataset-accessors { dataset-id: dataset-id, accessor: accessor })
)

;; Get data lineage record
;; @param lineage-id: ID of the lineage record
;; @returns: Lineage data or none
(define-read-only (get-data-lineage (lineage-id uint))
  (map-get? data-lineage { lineage-id: lineage-id })
)

;; Get category by ID
;; @param category-id: ID of the category
;; @returns: Category data or none
(define-read-only (get-category (category-id uint))
  (map-get? dataset-categories { category-id: category-id })
)

;; Get owner's dataset count
;; @param owner: Owner principal
;; @returns: Number of datasets owned
(define-read-only (get-owner-dataset-count (owner principal))
  (default-to { count: u0 } (map-get? owner-dataset-count { owner: owner }))
)

;; Get owner's dataset at index
;; @param owner: Owner principal
;; @param index: Index in owner's dataset list
;; @returns: Dataset ID or none
(define-read-only (get-owner-dataset-at-index (owner principal) (index uint))
  (map-get? owner-datasets { owner: owner, index: index })
)

;; Get number of derived datasets from source
;; @param source-dataset-id: Source dataset ID
;; @returns: Number of derived datasets
(define-read-only (get-source-derived-count (source-dataset-id uint))
  (default-to { count: u0 } (map-get? source-derived-count { source-dataset-id: source-dataset-id }))
)

;; Get lineage ID at index for source dataset
;; @param source-dataset-id: Source dataset ID
;; @param index: Index in derived list
;; @returns: Lineage ID or none
(define-read-only (get-derived-lineage-at-index (source-dataset-id uint) (index uint))
  (map-get? derived-from-source { source-dataset-id: source-dataset-id, index: index })
)

;; Check if a dataset exists and is active
;; @param dataset-id: ID to check
;; @returns: true if dataset exists and is active
(define-read-only (is-dataset-available (dataset-id uint))
  (is-dataset-active dataset-id)
)

;; Verify dataset hash
;; @param dataset-id: ID of the dataset
;; @param hash-to-verify: Hash to compare against stored hash
;; @returns: true if hashes match
(define-read-only (verify-dataset-hash (dataset-id uint) (hash-to-verify (buff 32)))
  (match (map-get? datasets { dataset-id: dataset-id })
    dataset (is-eq (get data-hash dataset) hash-to-verify)
    false
  )
)

;; Get total number of datasets
;; @returns: Total dataset count
(define-read-only (get-total-datasets)
  (var-get dataset-id-nonce)
)

;; Get total number of lineage records
;; @returns: Total lineage count
(define-read-only (get-total-lineage-records)
  (var-get lineage-id-nonce)
)

;; Get total number of categories
;; @returns: Total category count
(define-read-only (get-total-categories)
  (var-get category-id-nonce)
)

;; Get contract owner
;; @returns: Contract owner principal
(define-read-only (get-contract-owner)
  CONTRACT_OWNER
)
