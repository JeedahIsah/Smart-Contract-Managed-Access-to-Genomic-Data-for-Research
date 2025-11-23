;; title: consent-manager
;; version: 1.0.0
;; summary: Manage informed consent, consent revocation, and consent history for genomic data
;; description: This contract manages the consent workflow for genomic data access,
;;              providing GDPR/HIPAA compliance through explicit consent tracking,
;;              immutable audit trails, and consent template management.
;;              It integrates with access-control-manager for role validation.

;; traits
;;

;; token definitions
;;

;; constants
;;

;; Error codes (100-199: Authorization errors)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_DATA_OWNER (err u101))
(define-constant ERR_NOT_RESEARCHER (err u102))
(define-constant ERR_NOT_AUDITOR (err u103))

;; Error codes (200-299: Validation errors)
(define-constant ERR_CONSENT_NOT_FOUND (err u200))
(define-constant ERR_CONSENT_INACTIVE (err u201))
(define-constant ERR_CONSENT_EXPIRED (err u202))
(define-constant ERR_INVALID_DURATION (err u203))
(define-constant ERR_TEMPLATE_NOT_FOUND (err u204))
(define-constant ERR_INVALID_CONSENT_TYPE (err u205))

;; Consent type constants
(define-constant CONSENT_TYPE_GENERAL "general")
(define-constant CONSENT_TYPE_SPECIFIC "specific")
(define-constant CONSENT_TYPE_BROAD "broad")

;; Action constants for history
(define-constant ACTION_GRANTED "granted")
(define-constant ACTION_REVOKED "revoked")
(define-constant ACTION_EXPIRED "expired")

;; Contract owner (deployer)
(define-constant CONTRACT_OWNER tx-sender)

;; Access control manager contract (will be set to deployer's contract)
;; In production, this would be the actual deployed contract address

;; data vars
;;

;; Counter for consent IDs
(define-data-var consent-id-nonce uint u0)

;; Counter for history IDs
(define-data-var history-id-nonce uint u0)

;; Counter for template IDs
(define-data-var template-id-nonce uint u0)

;; data maps
;;

;; @desc Consent records - stores all consent grants
;; @key consent-id: uint - Unique identifier for the consent
;; @value data-owner: principal - Owner of the genomic data
;; @value researcher: principal - Researcher receiving consent
;; @value research-purpose: string-ascii 256 - Purpose of the research
;; @value consent-type: string-ascii 20 - Type of consent (general, specific, broad)
;; @value granted-at: uint - Block height when consent was granted
;; @value expires-at: uint - Block height when consent expires (0 = never)
;; @value is-active: bool - Whether the consent is currently active
;; @value consent-hash: buff 32 - Hash of the consent document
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
    consent-hash: (buff 32)
  }
)

;; @desc Consent history - immutable audit trail of all consent actions
;; @key history-id: uint - Unique identifier for the history entry
;; @value consent-id: uint - Associated consent ID
;; @value action: string-ascii 20 - Action taken (granted, revoked, expired)
;; @value actor: principal - Principal who performed the action
;; @value timestamp: uint - Block height when action occurred
;; @value reason: string-ascii 256 - Reason for the action
(define-map consent-history
  { history-id: uint }
  {
    consent-id: uint,
    action: (string-ascii 20),
    actor: principal,
    timestamp: uint,
    reason: (string-ascii 256)
  }
)

;; @desc Consent templates - reusable consent forms
;; @key template-id: uint - Unique identifier for the template
;; @value name: string-ascii 100 - Template name
;; @value description: string-ascii 256 - Template description
;; @value required-fields: list 10 string-ascii 50 - Required fields for this template
;; @value created-by: principal - Creator of the template
(define-map consent-templates
  { template-id: uint }
  {
    name: (string-ascii 100),
    description: (string-ascii 256),
    required-fields: (list 10 (string-ascii 50)),
    created-by: principal
  }
)

;; public functions
;;

;; @desc Grant consent for a researcher to access genomic data
;; @param researcher: principal - The researcher receiving consent
;; @param purpose: string-ascii 256 - Research purpose
;; @param consent-type: string-ascii 20 - Type of consent
;; @param duration: uint - Duration in blocks (0 = never expires)
;; @param consent-hash: buff 32 - Hash of the consent document
;; @returns (response uint uint) - Returns (ok consent-id) on success
(define-public (grant-consent
    (researcher principal)
    (purpose (string-ascii 256))
    (consent-type (string-ascii 20))
    (duration uint)
    (consent-hash (buff 32)))
  (let
    (
      (new-consent-id (+ (var-get consent-id-nonce) u1))
      (expiry (if (is-eq duration u0) u0 (+ stacks-block-height duration)))
    )
    ;; Only data owners can grant consent
    (asserts! (is-data-owner tx-sender) ERR_NOT_DATA_OWNER)

    ;; Validate consent type
    (asserts! (is-valid-consent-type consent-type) ERR_INVALID_CONSENT_TYPE)

    ;; Validate duration
    (asserts! (or (is-eq duration u0) (> duration u0)) ERR_INVALID_DURATION)

    ;; Create the consent record
    (map-set consent-records
      { consent-id: new-consent-id }
      {
        data-owner: tx-sender,
        researcher: researcher,
        research-purpose: purpose,
        consent-type: consent-type,
        granted-at: stacks-block-height,
        expires-at: expiry,
        is-active: true,
        consent-hash: consent-hash
      }
    )

    ;; Log to history
    (log-consent-action new-consent-id ACTION_GRANTED tx-sender purpose)

    ;; Increment the nonce
    (var-set consent-id-nonce new-consent-id)

    (ok new-consent-id)
  )
)

;; @desc Revoke a previously granted consent
;; @param consent-id: uint - The consent ID to revoke
;; @param reason: string-ascii 256 - Reason for revocation
;; @returns (response bool uint) - Returns (ok true) on success
(define-public (revoke-consent (consent-id uint) (reason (string-ascii 256)))
  (let
    (
      (consent (unwrap! (map-get? consent-records { consent-id: consent-id }) ERR_CONSENT_NOT_FOUND))
    )
    ;; Only the data owner can revoke their consent
    (asserts! (is-eq tx-sender (get data-owner consent)) ERR_NOT_DATA_OWNER)

    ;; Consent must be active
    (asserts! (get is-active consent) ERR_CONSENT_INACTIVE)

    ;; Update the consent record
    (map-set consent-records
      { consent-id: consent-id }
      (merge consent { is-active: false })
    )

    ;; Log to history
    (log-consent-action consent-id ACTION_REVOKED tx-sender reason)

    (ok true)
  )
)

;; @desc Create a reusable consent template
;; @param name: string-ascii 100 - Template name
;; @param description: string-ascii 256 - Template description
;; @param required-fields: list 10 string-ascii 50 - Required fields
;; @returns (response uint uint) - Returns (ok template-id) on success
(define-public (create-consent-template
    (name (string-ascii 100))
    (description (string-ascii 256))
    (required-fields (list 10 (string-ascii 50))))
  (let
    (
      (new-template-id (+ (var-get template-id-nonce) u1))
    )
    ;; Only data owners can create templates
    (asserts! (is-data-owner tx-sender) ERR_NOT_DATA_OWNER)

    ;; Create the template
    (map-set consent-templates
      { template-id: new-template-id }
      {
        name: name,
        description: description,
        required-fields: required-fields,
        created-by: tx-sender
      }
    )

    ;; Increment the nonce
    (var-set template-id-nonce new-template-id)

    (ok new-template-id)
  )
)

;; @desc Update consent status (for expiration checks)
;; @param consent-id: uint - The consent ID to check
;; @returns (response bool uint) - Returns (ok true) if updated
(define-public (update-consent-status (consent-id uint))
  (let
    (
      (consent (unwrap! (map-get? consent-records { consent-id: consent-id }) ERR_CONSENT_NOT_FOUND))
    )
    ;; Check if consent is expired
    (if (and
          (get is-active consent)
          (> (get expires-at consent) u0)
          (>= stacks-block-height (get expires-at consent)))
      (begin
        ;; Mark as inactive
        (map-set consent-records
          { consent-id: consent-id }
          (merge consent { is-active: false })
        )
        ;; Log expiration
        (log-consent-action consent-id ACTION_EXPIRED tx-sender "Consent expired")
        (ok true)
      )
      (ok false)
    )
  )
)

;; read only functions
;;

;; @desc Get a consent record by ID
;; @param consent-id: uint - The consent ID to query
;; @returns (optional {...}) - The consent record if found
(define-read-only (get-consent (consent-id uint))
  (map-get? consent-records { consent-id: consent-id })
)

;; @desc Get a consent template by ID
;; @param template-id: uint - The template ID to query
;; @returns (optional {...}) - The template if found
(define-read-only (get-consent-template (template-id uint))
  (map-get? consent-templates { template-id: template-id })
)

;; @desc Get a history entry by ID
;; @param history-id: uint - The history ID to query
;; @returns (optional {...}) - The history entry if found
(define-read-only (get-history-entry (history-id uint))
  (map-get? consent-history { history-id: history-id })
)

;; @desc Check if a consent is currently active and valid
;; @param consent-id: uint - The consent ID to check
;; @returns (response bool uint) - Returns (ok true) if active and valid
(define-read-only (is-consent-active (consent-id uint))
  (let
    (
      (consent (unwrap! (map-get? consent-records { consent-id: consent-id }) ERR_CONSENT_NOT_FOUND))
    )
    ;; Check if active
    (asserts! (get is-active consent) ERR_CONSENT_INACTIVE)

    ;; Check if not expired
    (asserts! (or
                (is-eq (get expires-at consent) u0)
                (< stacks-block-height (get expires-at consent)))
              ERR_CONSENT_EXPIRED)

    (ok true)
  )
)

;; @desc Get the current consent ID nonce
;; @returns uint - The current consent ID counter
(define-read-only (get-consent-id-nonce)
  (var-get consent-id-nonce)
)

;; @desc Get the current history ID nonce
;; @returns uint - The current history ID counter
(define-read-only (get-history-id-nonce)
  (var-get history-id-nonce)
)

;; @desc Get the current template ID nonce
;; @returns uint - The current template ID counter
(define-read-only (get-template-id-nonce)
  (var-get template-id-nonce)
)

;; private functions
;;

;; @desc Check if a principal is a data owner
;; @param user: principal - The user to check
;; @returns bool - True if user is a data owner
;; Note: In production, this would call the access-control-manager contract
;; For now, we use a simplified check (always returns true for testing)
(define-private (is-data-owner (user principal))
  (match (contract-call? .access-control-manager get-user-role user)
    user-data (and
                (is-eq (get role user-data) "data-owner")
                (get is-active user-data))
    false
  )
)

;; @desc Check if a principal is a researcher
;; @param user: principal - The user to check
;; @returns bool - True if user is a researcher
(define-private (is-researcher (user principal))
  (match (contract-call? .access-control-manager get-user-role user)
    user-data (and
                (is-eq (get role user-data) "researcher")
                (get is-active user-data))
    false
  )
)

;; @desc Check if a principal is an auditor
;; @param user: principal - The user to check
;; @returns bool - True if user is an auditor
(define-private (is-auditor (user principal))
  (match (contract-call? .access-control-manager get-user-role user)
    user-data (and
                (is-eq (get role user-data) "auditor")
                (get is-active user-data))
    false
  )
)

;; @desc Validate if a consent type is valid
;; @param consent-type: string-ascii 20 - The consent type to validate
;; @returns bool - True if consent type is valid
(define-private (is-valid-consent-type (consent-type (string-ascii 20)))
  (or
    (is-eq consent-type CONSENT_TYPE_GENERAL)
    (is-eq consent-type CONSENT_TYPE_SPECIFIC)
    (is-eq consent-type CONSENT_TYPE_BROAD)
  )
)

;; @desc Log a consent action to the history
;; @param consent-id: uint - The consent ID
;; @param action: string-ascii 20 - The action taken
;; @param actor: principal - Who performed the action
;; @param reason: string-ascii 256 - Reason for the action
;; @returns bool - Always returns true
(define-private (log-consent-action
    (consent-id uint)
    (action (string-ascii 20))
    (actor principal)
    (reason (string-ascii 256)))
  (let
    (
      (new-history-id (+ (var-get history-id-nonce) u1))
    )
    ;; Create history entry
    (map-set consent-history
      { history-id: new-history-id }
      {
        consent-id: consent-id,
        action: action,
        actor: actor,
        timestamp: stacks-block-height,
        reason: reason
      }
    )

    ;; Increment the nonce
    (var-set history-id-nonce new-history-id)

    true
  )
)
