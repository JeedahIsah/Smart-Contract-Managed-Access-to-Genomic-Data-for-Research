;; ============================================================================
;; CONSENT MANAGER CONTRACT
;; ============================================================================
;; Purpose: Manage informed consent for genomic data access, including consent
;;          granting, revocation, and immutable consent history for regulatory
;;          compliance (HIPAA, GDPR).
;;
;; Features:
;;   - Dynamic consent granting and revocation
;;   - Purpose-specific consent with configurable duration
;;   - Immutable consent history for audit trails
;;   - Consent templates for standardized consent types
;;   - Support for multiple consent types (research, clinical, etc.)
;;
;; Author: Genomic Data Access System
;; Version: 1.0.0
;; Compliance: GDPR Article 7 (Consent), HIPAA Privacy Rule
;; ============================================================================

;; ============================================================================
;; CONSTANTS & ERROR CODES
;; ============================================================================

;; Contract owner (deployer)
(define-constant CONTRACT_OWNER tx-sender)

;; Consent Type Constants
(define-constant CONSENT_TYPE_RESEARCH "research")
(define-constant CONSENT_TYPE_CLINICAL "clinical")
(define-constant CONSENT_TYPE_COMMERCIAL "commercial")
(define-constant CONSENT_TYPE_EDUCATIONAL "educational")

;; History Action Constants
(define-constant ACTION_GRANTED "granted")
(define-constant ACTION_REVOKED "revoked")
(define-constant ACTION_EXPIRED "expired")
(define-constant ACTION_MODIFIED "modified")

;; Error Codes
(define-constant ERR_UNAUTHORIZED (err u3000))
(define-constant ERR_CONSENT_NOT_FOUND (err u3001))
(define-constant ERR_CONSENT_ALREADY_EXISTS (err u3002))
(define-constant ERR_CONSENT_EXPIRED (err u3003))
(define-constant ERR_CONSENT_REVOKED (err u3004))
(define-constant ERR_INVALID_DURATION (err u3005))
(define-constant ERR_TEMPLATE_NOT_FOUND (err u3006))
(define-constant ERR_INVALID_CONSENT_TYPE (err u3007))
(define-constant ERR_CANNOT_CONSENT_SELF (err u3008))
(define-constant ERR_HISTORY_NOT_FOUND (err u3009))
(define-constant ERR_CONSENT_INACTIVE (err u3010))

;; ============================================================================
;; DATA MAPS & VARIABLES
;; ============================================================================

;; Counters for generating unique IDs
(define-data-var consent-id-nonce uint u0)
(define-data-var history-id-nonce uint u0)
(define-data-var template-id-nonce uint u0)

;; Consent records mapping
;; Tracks individual consent grants between data owners and researchers
(define-map consent-records
  { consent-id: uint }
  {
    data-owner: principal,
    researcher: principal,
    research-purpose: (string-ascii 256),
    consent-type: (string-ascii 20),
    granted-at: uint,
    expires-at: uint,
    is-active: bool,
    consent-hash: (buff 32),
    template-id: uint
  }
)

;; Consent history mapping (immutable audit trail)
;; Records all actions taken on consent records
(define-map consent-history
  { history-id: uint }
  {
    consent-id: uint,
    action: (string-ascii 20),
    actor: principal,
    timestamp: uint,
    reason: (string-ascii 256),
    previous-state: bool
  }
)

;; Consent templates mapping
;; Reusable templates for common consent types
(define-map consent-templates
  { template-id: uint }
  {
    name: (string-ascii 100),
    description: (string-ascii 256),
    consent-type: (string-ascii 20),
    default-duration: uint,
    created-by: principal,
    is-active: bool
  }
)

;; Quick lookup: active consents by data owner
(define-map owner-consent-count
  { owner: principal }
  { count: uint, active-count: uint }
)

;; Quick lookup: consents by researcher
(define-map researcher-consent-count
  { researcher: principal }
  { count: uint, active-count: uint }
)

;; Consent index by owner-researcher pair for quick lookup
(define-map consent-by-parties
  { data-owner: principal, researcher: principal, index: uint }
  { consent-id: uint }
)

;; Count of consents between parties
(define-map parties-consent-count
  { data-owner: principal, researcher: principal }
  { count: uint }
)

;; ============================================================================
;; PRIVATE FUNCTIONS
;; ============================================================================

;; Generate next consent ID
(define-private (get-next-consent-id)
  (let ((current-id (var-get consent-id-nonce)))
    (var-set consent-id-nonce (+ current-id u1))
    current-id
  )
)

;; Generate next history ID
(define-private (get-next-history-id)
  (let ((current-id (var-get history-id-nonce)))
    (var-set history-id-nonce (+ current-id u1))
    current-id
  )
)

;; Generate next template ID
(define-private (get-next-template-id)
  (let ((current-id (var-get template-id-nonce)))
    (var-set template-id-nonce (+ current-id u1))
    current-id
  )
)

;; Check if consent type is valid
(define-private (is-valid-consent-type (consent-type (string-ascii 20)))
  (or 
    (is-eq consent-type CONSENT_TYPE_RESEARCH)
    (or 
      (is-eq consent-type CONSENT_TYPE_CLINICAL)
      (or 
        (is-eq consent-type CONSENT_TYPE_COMMERCIAL)
        (is-eq consent-type CONSENT_TYPE_EDUCATIONAL)
      )
    )
  )
)

;; Check if consent is expired
(define-private (is-consent-expired (expires-at uint))
  (> stacks-block-height expires-at)
)

;; Record consent history entry
(define-private (record-history 
  (consent-id uint) 
  (action (string-ascii 20)) 
  (actor principal) 
  (reason (string-ascii 256))
  (previous-state bool)
)
  (let ((history-id (get-next-history-id)))
    (map-set consent-history
      { history-id: history-id }
      {
        consent-id: consent-id,
        action: action,
        actor: actor,
        timestamp: stacks-block-height,
        reason: reason,
        previous-state: previous-state
      }
    )
    history-id
  )
)

;; Update owner consent counts
(define-private (update-owner-counts (owner principal) (delta-total int) (delta-active int))
  (let (
    (current (default-to { count: u0, active-count: u0 } (map-get? owner-consent-count { owner: owner })))
  )
    (map-set owner-consent-count
      { owner: owner }
      {
        count: (if (> delta-total 0)
          (+ (get count current) (to-uint delta-total))
          (get count current)
        ),
        active-count: (if (> delta-active 0)
          (+ (get active-count current) (to-uint delta-active))
          (if (< delta-active 0)
            (if (> (get active-count current) u0)
              (- (get active-count current) u1)
              u0
            )
            (get active-count current)
          )
        )
      }
    )
  )
)

;; Update researcher consent counts
(define-private (update-researcher-counts (researcher principal) (delta-total int) (delta-active int))
  (let (
    (current (default-to { count: u0, active-count: u0 } (map-get? researcher-consent-count { researcher: researcher })))
  )
    (map-set researcher-consent-count
      { researcher: researcher }
      {
        count: (if (> delta-total 0)
          (+ (get count current) (to-uint delta-total))
          (get count current)
        ),
        active-count: (if (> delta-active 0)
          (+ (get active-count current) (to-uint delta-active))
          (if (< delta-active 0)
            (if (> (get active-count current) u0)
              (- (get active-count current) u1)
              u0
            )
            (get active-count current)
          )
        )
      }
    )
  )
)

;; Index consent by owner-researcher pair
(define-private (index-consent-by-parties (data-owner principal) (researcher principal) (consent-id uint))
  (let (
    (current-count (default-to { count: u0 } (map-get? parties-consent-count { data-owner: data-owner, researcher: researcher })))
    (new-index (get count current-count))
  )
    ;; Add to index
    (map-set consent-by-parties
      { data-owner: data-owner, researcher: researcher, index: new-index }
      { consent-id: consent-id }
    )
    ;; Increment count
    (map-set parties-consent-count
      { data-owner: data-owner, researcher: researcher }
      { count: (+ new-index u1) }
    )
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - CONSENT MANAGEMENT
;; ============================================================================

;; Grant consent to a researcher for a specific purpose
;; @param researcher: Principal receiving consent
;; @param research-purpose: Description of the research purpose
;; @param consent-type: Type of consent (research, clinical, etc.)
;; @param duration: Number of blocks the consent is valid for
;; @param consent-hash: Hash of the full consent document (stored off-chain)
;; @returns: (ok consent-id) on success, error on failure
(define-public (grant-consent 
  (researcher principal)
  (research-purpose (string-ascii 256))
  (consent-type (string-ascii 20))
  (duration uint)
  (consent-hash (buff 32))
)
  (let (
    (caller tx-sender)
    (consent-id (get-next-consent-id))
    (expires-at (+ stacks-block-height duration))
  )
    ;; Cannot grant consent to self
    (asserts! (not (is-eq caller researcher)) ERR_CANNOT_CONSENT_SELF)
    
    ;; Validate consent type
    (asserts! (is-valid-consent-type consent-type) ERR_INVALID_CONSENT_TYPE)
    
    ;; Duration must be positive
    (asserts! (> duration u0) ERR_INVALID_DURATION)
    
    ;; Create consent record
    (map-set consent-records
      { consent-id: consent-id }
      {
        data-owner: caller,
        researcher: researcher,
        research-purpose: research-purpose,
        consent-type: consent-type,
        granted-at: stacks-block-height,
        expires-at: expires-at,
        is-active: true,
        consent-hash: consent-hash,
        template-id: u0
      }
    )
    
    ;; Record history
    (record-history consent-id ACTION_GRANTED caller "Initial consent grant" false)
    
    ;; Update counts
    (update-owner-counts caller 1 1)
    (update-researcher-counts researcher 1 1)
    
    ;; Index by parties
    (index-consent-by-parties caller researcher consent-id)
    
    (ok consent-id)
  )
)

;; Grant consent using a predefined template
;; @param researcher: Principal receiving consent
;; @param research-purpose: Description of the research purpose
;; @param template-id: ID of the consent template to use
;; @param consent-hash: Hash of the full consent document
;; @returns: (ok consent-id) on success, error on failure
(define-public (grant-consent-from-template 
  (researcher principal)
  (research-purpose (string-ascii 256))
  (template-id uint)
  (consent-hash (buff 32))
)
  (let (
    (caller tx-sender)
    (template (unwrap! (map-get? consent-templates { template-id: template-id }) ERR_TEMPLATE_NOT_FOUND))
    (consent-id (get-next-consent-id))
    (expires-at (+ stacks-block-height (get default-duration template)))
  )
    ;; Template must be active
    (asserts! (get is-active template) ERR_TEMPLATE_NOT_FOUND)
    
    ;; Cannot grant consent to self
    (asserts! (not (is-eq caller researcher)) ERR_CANNOT_CONSENT_SELF)
    
    ;; Create consent record using template
    (map-set consent-records
      { consent-id: consent-id }
      {
        data-owner: caller,
        researcher: researcher,
        research-purpose: research-purpose,
        consent-type: (get consent-type template),
        granted-at: stacks-block-height,
        expires-at: expires-at,
        is-active: true,
        consent-hash: consent-hash,
        template-id: template-id
      }
    )
    
    ;; Record history
    (record-history consent-id ACTION_GRANTED caller "Consent granted from template" false)
    
    ;; Update counts
    (update-owner-counts caller 1 1)
    (update-researcher-counts researcher 1 1)
    
    ;; Index by parties
    (index-consent-by-parties caller researcher consent-id)
    
    (ok consent-id)
  )
)

;; Revoke a previously granted consent
;; @param consent-id: ID of the consent to revoke
;; @param reason: Reason for revocation
;; @returns: (ok true) on success, error on failure
(define-public (revoke-consent (consent-id uint) (reason (string-ascii 256)))
  (let (
    (caller tx-sender)
    (consent (unwrap! (map-get? consent-records { consent-id: consent-id }) ERR_CONSENT_NOT_FOUND))
  )
    ;; Only data owner can revoke their consent
    (asserts! (is-eq caller (get data-owner consent)) ERR_UNAUTHORIZED)
    
    ;; Consent must be active
    (asserts! (get is-active consent) ERR_CONSENT_REVOKED)
    
    ;; Update consent to inactive
    (map-set consent-records
      { consent-id: consent-id }
      (merge consent { is-active: false })
    )
    
    ;; Record history
    (record-history consent-id ACTION_REVOKED caller reason true)
    
    ;; Update counts (decrease active)
    (update-owner-counts caller 0 -1)
    (update-researcher-counts (get researcher consent) 0 -1)
    
    (ok true)
  )
)

;; Extend the duration of an existing consent
;; @param consent-id: ID of the consent to extend
;; @param additional-duration: Number of blocks to extend by
;; @returns: (ok new-expires-at) on success, error on failure
(define-public (extend-consent (consent-id uint) (additional-duration uint))
  (let (
    (caller tx-sender)
    (consent (unwrap! (map-get? consent-records { consent-id: consent-id }) ERR_CONSENT_NOT_FOUND))
    (new-expires-at (+ (get expires-at consent) additional-duration))
  )
    ;; Only data owner can extend consent
    (asserts! (is-eq caller (get data-owner consent)) ERR_UNAUTHORIZED)
    
    ;; Consent must be active
    (asserts! (get is-active consent) ERR_CONSENT_INACTIVE)
    
    ;; Additional duration must be positive
    (asserts! (> additional-duration u0) ERR_INVALID_DURATION)
    
    ;; Update expiration
    (map-set consent-records
      { consent-id: consent-id }
      (merge consent { expires-at: new-expires-at })
    )
    
    ;; Record history
    (record-history consent-id ACTION_MODIFIED caller "Consent duration extended" true)
    
    (ok new-expires-at)
  )
)

;; ============================================================================
;; PUBLIC FUNCTIONS - CONSENT TEMPLATES
;; ============================================================================

;; Create a new consent template
;; @param name: Template name
;; @param description: Template description
;; @param consent-type: Type of consent this template is for
;; @param default-duration: Default duration in blocks
;; @returns: (ok template-id) on success, error on failure
(define-public (create-consent-template 
  (name (string-ascii 100))
  (description (string-ascii 256))
  (consent-type (string-ascii 20))
  (default-duration uint)
)
  (let (
    (caller tx-sender)
    (template-id (get-next-template-id))
  )
    ;; Validate consent type
    (asserts! (is-valid-consent-type consent-type) ERR_INVALID_CONSENT_TYPE)
    
    ;; Duration must be positive
    (asserts! (> default-duration u0) ERR_INVALID_DURATION)
    
    ;; Create template
    (map-set consent-templates
      { template-id: template-id }
      {
        name: name,
        description: description,
        consent-type: consent-type,
        default-duration: default-duration,
        created-by: caller,
        is-active: true
      }
    )
    
    (ok template-id)
  )
)

;; Deactivate a consent template
;; @param template-id: ID of the template to deactivate
;; @returns: (ok true) on success, error on failure
(define-public (deactivate-template (template-id uint))
  (let (
    (caller tx-sender)
    (template (unwrap! (map-get? consent-templates { template-id: template-id }) ERR_TEMPLATE_NOT_FOUND))
  )
    ;; Only template creator or contract owner can deactivate
    (asserts! (or 
      (is-eq caller (get created-by template))
      (is-eq caller CONTRACT_OWNER)
    ) ERR_UNAUTHORIZED)
    
    ;; Deactivate template
    (map-set consent-templates
      { template-id: template-id }
      (merge template { is-active: false })
    )
    
    (ok true)
  )
)

;; ============================================================================
;; READ-ONLY FUNCTIONS
;; ============================================================================

;; Get consent record by ID
;; @param consent-id: ID of the consent to retrieve
;; @returns: Consent data or none
(define-read-only (get-consent (consent-id uint))
  (map-get? consent-records { consent-id: consent-id })
)

;; Check if consent is currently valid (active and not expired)
;; @param consent-id: ID of the consent to check
;; @returns: true if consent is valid
(define-read-only (is-consent-valid (consent-id uint))
  (match (map-get? consent-records { consent-id: consent-id })
    consent (and 
      (get is-active consent)
      (not (is-consent-expired (get expires-at consent)))
    )
    false
  )
)

;; Check if a researcher has valid consent from a data owner
;; @param data-owner: Data owner principal
;; @param researcher: Researcher principal
;; @param consent-id: Consent ID to verify
;; @returns: true if consent is valid for this pair
(define-read-only (has-valid-consent (data-owner principal) (researcher principal) (consent-id uint))
  (match (map-get? consent-records { consent-id: consent-id })
    consent (and
      (is-eq (get data-owner consent) data-owner)
      (is-eq (get researcher consent) researcher)
      (get is-active consent)
      (not (is-consent-expired (get expires-at consent)))
    )
    false
  )
)

;; Get consent history entry
;; @param history-id: ID of the history entry
;; @returns: History data or none
(define-read-only (get-consent-history (history-id uint))
  (map-get? consent-history { history-id: history-id })
)

;; Get consent template by ID
;; @param template-id: ID of the template
;; @returns: Template data or none
(define-read-only (get-consent-template (template-id uint))
  (map-get? consent-templates { template-id: template-id })
)

;; Get data owner's consent counts
;; @param owner: Data owner principal
;; @returns: Count information
(define-read-only (get-owner-consent-stats (owner principal))
  (default-to { count: u0, active-count: u0 } (map-get? owner-consent-count { owner: owner }))
)

;; Get researcher's consent counts
;; @param researcher: Researcher principal
;; @returns: Count information
(define-read-only (get-researcher-consent-stats (researcher principal))
  (default-to { count: u0, active-count: u0 } (map-get? researcher-consent-count { researcher: researcher }))
)

;; Get consent count between two parties
;; @param data-owner: Data owner principal
;; @param researcher: Researcher principal
;; @returns: Number of consents between the parties
(define-read-only (get-parties-consent-count (data-owner principal) (researcher principal))
  (default-to { count: u0 } (map-get? parties-consent-count { data-owner: data-owner, researcher: researcher }))
)

;; Get consent ID at index for owner-researcher pair
;; @param data-owner: Data owner principal
;; @param researcher: Researcher principal
;; @param index: Index to retrieve
;; @returns: Consent ID or none
(define-read-only (get-consent-by-parties-at-index (data-owner principal) (researcher principal) (index uint))
  (map-get? consent-by-parties { data-owner: data-owner, researcher: researcher, index: index })
)

;; Get total number of consents created
;; @returns: Total consent count
(define-read-only (get-total-consents)
  (var-get consent-id-nonce)
)

;; Get total number of history entries
;; @returns: Total history count
(define-read-only (get-total-history-entries)
  (var-get history-id-nonce)
)

;; Get total number of templates
;; @returns: Total template count
(define-read-only (get-total-templates)
  (var-get template-id-nonce)
)

;; Get time remaining on a consent
;; @param consent-id: ID of the consent
;; @returns: Blocks remaining or 0 if expired
(define-read-only (get-consent-time-remaining (consent-id uint))
  (match (map-get? consent-records { consent-id: consent-id })
    consent (if (> (get expires-at consent) stacks-block-height)
      (- (get expires-at consent) stacks-block-height)
      u0
    )
    u0
  )
)

;; Get contract owner
;; @returns: Contract owner principal
(define-read-only (get-contract-owner)
  CONTRACT_OWNER
)
