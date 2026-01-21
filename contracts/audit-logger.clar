;; ============================================================================
;; AUDIT LOGGER CONTRACT
;; ============================================================================
;; Purpose: Immutable audit trail for all system activities and data access 
;;          events. Provides HIPAA/GDPR-compliant logging for the genomic 
;;          data research platform.
;;
;; Features:
;;   - Immutable event logging (events can never be deleted)
;;   - Event categorization by type and severity
;;   - Actor and resource tracking for forensic analysis
;;   - Compliance report generation
;;   - Time-bounded event queries
;;
;; Author: Genomic Data Access System
;; Version: 1.0.0
;; Compliance: HIPAA Audit Controls, GDPR Article 30
;; ============================================================================

;; ============================================================================
;; CONSTANTS & ERROR CODES
;; ============================================================================

;; Contract owner (deployer)
(define-constant CONTRACT_OWNER tx-sender)

;; Event Type Constants
(define-constant EVENT_ACCESS_REQUEST "access-request")
(define-constant EVENT_ACCESS_APPROVED "access-approved")
(define-constant EVENT_ACCESS_REJECTED "access-rejected")
(define-constant EVENT_ACCESS_REVOKED "access-revoked")
(define-constant EVENT_CONSENT_GRANTED "consent-granted")
(define-constant EVENT_CONSENT_REVOKED "consent-revoked")
(define-constant EVENT_DATA_REGISTERED "data-registered")
(define-constant EVENT_DATA_ACCESSED "data-accessed")
(define-constant EVENT_USER_REGISTERED "user-registered")
(define-constant EVENT_POLICY_CREATED "policy-created")

;; Status Constants
(define-constant STATUS_SUCCESS "success")
(define-constant STATUS_FAILED "failed")
(define-constant STATUS_PENDING "pending")

;; Severity Levels
(define-constant SEVERITY_INFO "info")
(define-constant SEVERITY_WARNING "warning")
(define-constant SEVERITY_CRITICAL "critical")

;; Report Type Constants
(define-constant REPORT_ACCESS "access-report")
(define-constant REPORT_CONSENT "consent-report")
(define-constant REPORT_COMPLIANCE "compliance-report")

;; Error Codes
(define-constant ERR_UNAUTHORIZED (err u2000))
(define-constant ERR_EVENT_NOT_FOUND (err u2001))
(define-constant ERR_INVALID_DATE_RANGE (err u2002))
(define-constant ERR_REPORT_NOT_FOUND (err u2003))
(define-constant ERR_INVALID_EVENT_TYPE (err u2004))
(define-constant ERR_CALLER_NOT_AUTHORIZED (err u2005))

;; ============================================================================
;; DATA MAPS & VARIABLES
;; ============================================================================

;; Counter for generating unique IDs
(define-data-var event-id-nonce uint u0)
(define-data-var report-id-nonce uint u0)

;; Authorized callers - contracts that can log events
(define-map authorized-callers
  { caller: principal }
  { is-authorized: bool, authorized-at: uint }
)

;; Audit events mapping
;; Stores immutable audit events for all system activities
(define-map audit-events
  { event-id: uint }
  {
    event-type: (string-ascii 30),
    actor: principal,
    resource-id: (string-ascii 64),
    action: (string-ascii 30),
    timestamp: uint,
    details: (string-ascii 256),
    status: (string-ascii 10),
    severity: (string-ascii 10),
    related-id: uint
  }
)

;; Event index by actor - for efficient actor-based queries
(define-map events-by-actor
  { actor: principal, index: uint }
  { event-id: uint }
)

;; Actor event count
(define-map actor-event-count
  { actor: principal }
  { count: uint }
)

;; Event index by resource - for efficient resource-based queries
(define-map events-by-resource
  { resource-id: (string-ascii 64), index: uint }
  { event-id: uint }
)

;; Resource event count
(define-map resource-event-count
  { resource-id: (string-ascii 64) }
  { count: uint }
)

;; Compliance reports mapping
(define-map compliance-reports
  { report-id: uint }
  {
    generated-by: principal,
    report-type: (string-ascii 30),
    period-start: uint,
    period-end: uint,
    event-count: uint,
    generated-at: uint,
    report-hash: (buff 32)
  }
)

;; Daily event statistics
(define-map daily-stats
  { day: uint }
  {
    total-events: uint,
    access-events: uint,
    consent-events: uint,
    critical-events: uint
  }
)

;; ============================================================================
;; PRIVATE FUNCTIONS
;; ============================================================================

;; Generate next event ID
(define-private (get-next-event-id)
  (let ((current-id (var-get event-id-nonce)))
    (var-set event-id-nonce (+ current-id u1))
    current-id
  )
)

;; Generate next report ID
(define-private (get-next-report-id)
  (let ((current-id (var-get report-id-nonce)))
    (var-set report-id-nonce (+ current-id u1))
    current-id
  )
)

;; Check if caller is authorized to log events
(define-private (is-authorized-caller (caller principal))
  (or 
    (is-eq caller CONTRACT_OWNER)
    (default-to false 
      (get is-authorized (map-get? authorized-callers { caller: caller }))
    )
  )
)

;; Calculate day number from block height (approximate: ~144 blocks/day)
(define-private (get-day-from-block (blk-height uint))
  (/ blk-height u144)
)

;; Increment actor event count and add to index
(define-private (index-event-by-actor (actor principal) (event-id uint))
  (let (
    (current-count (default-to { count: u0 } (map-get? actor-event-count { actor: actor })))
    (new-count (get count current-count))
  )
    ;; Add to actor index
    (map-set events-by-actor
      { actor: actor, index: new-count }
      { event-id: event-id }
    )
    ;; Increment count
    (map-set actor-event-count
      { actor: actor }
      { count: (+ new-count u1) }
    )
  )
)

;; Increment resource event count and add to index
(define-private (index-event-by-resource (resource-id (string-ascii 64)) (event-id uint))
  (let (
    (current-count (default-to { count: u0 } (map-get? resource-event-count { resource-id: resource-id })))
    (new-count (get count current-count))
  )
    ;; Add to resource index
    (map-set events-by-resource
      { resource-id: resource-id, index: new-count }
      { event-id: event-id }
    )
    ;; Increment count
    (map-set resource-event-count
      { resource-id: resource-id }
      { count: (+ new-count u1) }
    )
  )
)

;; Update daily statistics
(define-private (update-daily-stats (event-type (string-ascii 30)) (severity (string-ascii 10)))
  (let (
    (day (get-day-from-block stacks-block-height))
    (current-stats (default-to 
      { total-events: u0, access-events: u0, consent-events: u0, critical-events: u0 }
      (map-get? daily-stats { day: day })
    ))
  )
    (map-set daily-stats
      { day: day }
      {
        total-events: (+ (get total-events current-stats) u1),
        access-events: (if (is-eq event-type EVENT_ACCESS_REQUEST)
          (+ (get access-events current-stats) u1)
          (get access-events current-stats)
        ),
        consent-events: (if (is-eq event-type EVENT_CONSENT_GRANTED)
          (+ (get consent-events current-stats) u1)
          (get consent-events current-stats)
        ),
        critical-events: (if (is-eq severity SEVERITY_CRITICAL)
          (+ (get critical-events current-stats) u1)
          (get critical-events current-stats)
        )
      }
    )
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - CALLER AUTHORIZATION
;; ============================================================================

;; Authorize a caller (contract) to log events
;; @param caller: Principal to authorize
;; @returns: (ok true) on success, error on failure
(define-public (authorize-caller (caller principal))
  (begin
    ;; Only contract owner can authorize callers
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    
    (map-set authorized-callers
      { caller: caller }
      { is-authorized: true, authorized-at: stacks-block-height }
    )
    
    (ok true)
  )
)

;; Revoke authorization for a caller
;; @param caller: Principal to revoke
;; @returns: (ok true) on success, error on failure
(define-public (revoke-caller (caller principal))
  (begin
    ;; Only contract owner can revoke callers
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    
    (map-set authorized-callers
      { caller: caller }
      { is-authorized: false, authorized-at: stacks-block-height }
    )
    
    (ok true)
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - EVENT LOGGING
;; ============================================================================

;; Log an audit event
;; @param event-type: Type of event (access-request, consent-granted, etc.)
;; @param resource-id: ID of the resource being acted upon
;; @param action: Specific action taken
;; @param details: Human-readable details about the event
;; @param status: Status of the action (success, failed, pending)
;; @param severity: Event severity (info, warning, critical)
;; @param related-id: Related entity ID (grant-id, consent-id, etc.)
;; @returns: (ok event-id) on success, error on failure
(define-public (log-event 
  (event-type (string-ascii 30))
  (resource-id (string-ascii 64))
  (action (string-ascii 30))
  (details (string-ascii 256))
  (status (string-ascii 10))
  (severity (string-ascii 10))
  (related-id uint)
)
  (let (
    (caller tx-sender)
    (event-id (get-next-event-id))
  )
    ;; Caller must be authorized
    (asserts! (is-authorized-caller caller) ERR_CALLER_NOT_AUTHORIZED)
    
    ;; Store the event (immutable once written)
    (map-set audit-events
      { event-id: event-id }
      {
        event-type: event-type,
        actor: caller,
        resource-id: resource-id,
        action: action,
        timestamp: stacks-block-height,
        details: details,
        status: status,
        severity: severity,
        related-id: related-id
      }
    )
    
    ;; Index by actor
    (index-event-by-actor caller event-id)
    
    ;; Index by resource
    (index-event-by-resource resource-id event-id)
    
    ;; Update daily statistics
    (update-daily-stats event-type severity)
    
    (ok event-id)
  )
)

;; Log an access request event (convenience function)
;; @param resource-id: Dataset or policy ID
;; @param requester: Principal who requested access
;; @param details: Request details
;; @param related-id: Grant ID
;; @returns: (ok event-id) on success, error on failure
(define-public (log-access-request 
  (resource-id (string-ascii 64))
  (details (string-ascii 256))
  (related-id uint)
)
  (log-event 
    EVENT_ACCESS_REQUEST
    resource-id
    "request-submitted"
    details
    STATUS_PENDING
    SEVERITY_INFO
    related-id
  )
)

;; Log an access approval event (convenience function)
;; @param resource-id: Dataset or policy ID
;; @param details: Approval details
;; @param related-id: Grant ID
;; @returns: (ok event-id) on success, error on failure
(define-public (log-access-approved 
  (resource-id (string-ascii 64))
  (details (string-ascii 256))
  (related-id uint)
)
  (log-event 
    EVENT_ACCESS_APPROVED
    resource-id
    "access-granted"
    details
    STATUS_SUCCESS
    SEVERITY_INFO
    related-id
  )
)

;; Log a consent granted event (convenience function)
;; @param resource-id: Consent or data ID
;; @param details: Consent details
;; @param related-id: Consent ID
;; @returns: (ok event-id) on success, error on failure
(define-public (log-consent-granted 
  (resource-id (string-ascii 64))
  (details (string-ascii 256))
  (related-id uint)
)
  (log-event 
    EVENT_CONSENT_GRANTED
    resource-id
    "consent-granted"
    details
    STATUS_SUCCESS
    SEVERITY_INFO
    related-id
  )
)

;; Log a consent revocation event (convenience function)
;; @param resource-id: Consent or data ID
;; @param details: Revocation reason
;; @param related-id: Consent ID
;; @returns: (ok event-id) on success, error on failure
(define-public (log-consent-revoked 
  (resource-id (string-ascii 64))
  (details (string-ascii 256))
  (related-id uint)
)
  (log-event 
    EVENT_CONSENT_REVOKED
    resource-id
    "consent-revoked"
    details
    STATUS_SUCCESS
    SEVERITY_WARNING
    related-id
  )
)

;; Log a data registration event (convenience function)
;; @param resource-id: Dataset ID
;; @param details: Registration details
;; @param related-id: Dataset registry ID
;; @returns: (ok event-id) on success, error on failure
(define-public (log-data-registered 
  (resource-id (string-ascii 64))
  (details (string-ascii 256))
  (related-id uint)
)
  (log-event 
    EVENT_DATA_REGISTERED
    resource-id
    "data-registered"
    details
    STATUS_SUCCESS
    SEVERITY_INFO
    related-id
  )
)

;; Log a security or critical event
;; @param resource-id: Affected resource
;; @param action: Security action
;; @param details: Security event details
;; @returns: (ok event-id) on success, error on failure
(define-public (log-security-event 
  (resource-id (string-ascii 64))
  (action (string-ascii 30))
  (details (string-ascii 256))
)
  (log-event 
    "security-event"
    resource-id
    action
    details
    STATUS_SUCCESS
    SEVERITY_CRITICAL
    u0
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - COMPLIANCE REPORTING
;; ============================================================================

;; Generate a compliance report for a given period
;; @param report-type: Type of report (access, consent, compliance)
;; @param period-start: Start block height
;; @param period-end: End block height
;; @param event-count: Number of events in the period
;; @param report-hash: Hash of the full report data (stored off-chain)
;; @returns: (ok report-id) on success, error on failure
(define-public (generate-compliance-report 
  (report-type (string-ascii 30))
  (period-start uint)
  (period-end uint)
  (event-count uint)
  (report-hash (buff 32))
)
  (let (
    (caller tx-sender)
    (report-id (get-next-report-id))
  )
    ;; Caller must be authorized
    (asserts! (is-authorized-caller caller) ERR_CALLER_NOT_AUTHORIZED)
    
    ;; Period must be valid
    (asserts! (< period-start period-end) ERR_INVALID_DATE_RANGE)
    
    ;; Store the report
    (map-set compliance-reports
      { report-id: report-id }
      {
        generated-by: caller,
        report-type: report-type,
        period-start: period-start,
        period-end: period-end,
        event-count: event-count,
        generated-at: stacks-block-height,
        report-hash: report-hash
      }
    )
    
    (ok report-id)
  )
)

;; ============================================================================
;; READ-ONLY FUNCTIONS
;; ============================================================================

;; Get an audit event by ID
;; @param event-id: ID of the event to retrieve
;; @returns: Event data or none
(define-read-only (get-event (event-id uint))
  (map-get? audit-events { event-id: event-id })
)

;; Get total number of events logged
;; @returns: Total event count
(define-read-only (get-total-events)
  (var-get event-id-nonce)
)

;; Get actor's event count
;; @param actor: Principal to query
;; @returns: Number of events for this actor
(define-read-only (get-actor-event-count (actor principal))
  (default-to { count: u0 } (map-get? actor-event-count { actor: actor }))
)

;; Get an event ID from actor index
;; @param actor: Principal to query
;; @param index: Index in the actor's event list
;; @returns: Event ID or none
(define-read-only (get-actor-event-at-index (actor principal) (index uint))
  (map-get? events-by-actor { actor: actor, index: index })
)

;; Get resource's event count
;; @param resource-id: Resource ID to query
;; @returns: Number of events for this resource
(define-read-only (get-resource-event-count (resource-id (string-ascii 64)))
  (default-to { count: u0 } (map-get? resource-event-count { resource-id: resource-id }))
)

;; Get an event ID from resource index
;; @param resource-id: Resource ID to query
;; @param index: Index in the resource's event list
;; @returns: Event ID or none
(define-read-only (get-resource-event-at-index (resource-id (string-ascii 64)) (index uint))
  (map-get? events-by-resource { resource-id: resource-id, index: index })
)

;; Get daily statistics for a specific day
;; @param day: Day number (block height / 144)
;; @returns: Daily stats or default zeros
(define-read-only (get-daily-stats (day uint))
  (default-to 
    { total-events: u0, access-events: u0, consent-events: u0, critical-events: u0 }
    (map-get? daily-stats { day: day })
  )
)

;; Get current day number
;; @returns: Current day based on block height
(define-read-only (get-current-day)
  (get-day-from-block stacks-block-height)
)

;; Get a compliance report by ID
;; @param report-id: ID of the report to retrieve
;; @returns: Report data or none
(define-read-only (get-compliance-report (report-id uint))
  (map-get? compliance-reports { report-id: report-id })
)

;; Get total number of reports generated
;; @returns: Total report count
(define-read-only (get-total-reports)
  (var-get report-id-nonce)
)

;; Check if a caller is authorized
;; @param caller: Principal to check
;; @returns: true if caller is authorized
(define-read-only (is-caller-authorized (caller principal))
  (is-authorized-caller caller)
)

;; Get authorization details for a caller
;; @param caller: Principal to query
;; @returns: Authorization data or none
(define-read-only (get-caller-authorization (caller principal))
  (map-get? authorized-callers { caller: caller })
)

;; Get contract owner
;; @returns: Contract owner principal
(define-read-only (get-contract-owner)
  CONTRACT_OWNER
)
