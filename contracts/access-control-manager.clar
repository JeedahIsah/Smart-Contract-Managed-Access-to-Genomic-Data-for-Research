;; title: access-control-manager
;; version: 1.0.0
;; summary: Core access control system managing permissions, roles, and access policies for genomic data
;; description: This contract forms the foundation of the genomic data access control system,
;;              managing all permission logic, role-based access control (RBAC), and access workflows.
;;              It provides the authorization layer for all other contracts in the system.

;; traits
;;

;; token definitions
;;

;; constants
;;

;; Error codes (100-199: Authorization errors)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_ADMIN (err u101))
(define-constant ERR_NOT_DATA_OWNER (err u102))
(define-constant ERR_INVALID_ROLE (err u103))
(define-constant ERR_USER_ALREADY_REGISTERED (err u104))

;; Error codes (200-299: Validation errors)
(define-constant ERR_INVALID_POLICY (err u200))
(define-constant ERR_POLICY_NOT_FOUND (err u201))
(define-constant ERR_GRANT_NOT_FOUND (err u202))
(define-constant ERR_POLICY_EXPIRED (err u203))
(define-constant ERR_GRANT_EXPIRED (err u204))
(define-constant ERR_POLICY_INACTIVE (err u205))
(define-constant ERR_GRANT_ALREADY_EXISTS (err u206))
(define-constant ERR_INVALID_EXPIRY (err u207))

;; Role constants
(define-constant ROLE_ADMIN "admin")
(define-constant ROLE_DATA_OWNER "data-owner")
(define-constant ROLE_RESEARCHER "researcher")
(define-constant ROLE_AUDITOR "auditor")

;; Policy type constants
(define-constant POLICY_TYPE_OPEN "open")
(define-constant POLICY_TYPE_RESTRICTED "restricted")
(define-constant POLICY_TYPE_APPROVAL "approval-required")

;; Grant status constants
(define-constant STATUS_PENDING "pending")
(define-constant STATUS_APPROVED "approved")
(define-constant STATUS_REVOKED "revoked")
(define-constant STATUS_EXPIRED "expired")

;; Contract owner (deployer)
(define-constant CONTRACT_OWNER tx-sender)

;; data vars
;;

;; Counter for policy IDs
(define-data-var policy-id-nonce uint u0)

;; Counter for grant IDs
(define-data-var grant-id-nonce uint u0)

;; data maps
;;

;; @desc User roles mapping - stores role and institution for each user
;; @key user: principal - The user's principal address
;; @value role: string-ascii 20 - The user's role (admin, data-owner, researcher, auditor)
;; @value institution: principal - The institution the user belongs to
;; @value registered-at: uint - Block height when user was registered
;; @value is-active: bool - Whether the user account is active
(define-map user-roles
  { user: principal }
  {
    role: (string-ascii 20),
    institution: principal,
    registered-at: uint,
    is-active: bool
  }
)

;; @desc Access policies - defines access rules for genomic datasets
;; @key policy-id: uint - Unique identifier for the policy
;; @value data-owner: principal - Owner of the data
;; @value data-id: string-ascii 64 - Identifier for the dataset
;; @value policy-type: string-ascii 20 - Type of policy (open, restricted, approval-required)
;; @value created-at: uint - Block height when policy was created
;; @value expires-at: uint - Block height when policy expires (0 = never)
;; @value is-active: bool - Whether the policy is currently active
(define-map access-policies
  { policy-id: uint }
  {
    data-owner: principal,
    data-id: (string-ascii 64),
    policy-type: (string-ascii 20),
    created-at: uint,
    expires-at: uint,
    is-active: bool
  }
)

;; @desc Access grants - tracks approved access to datasets
;; @key grant-id: uint - Unique identifier for the grant
;; @value requester: principal - The researcher requesting access
;; @value data-owner: principal - Owner of the data
;; @value policy-id: uint - Associated policy ID
;; @value status: string-ascii 10 - Current status (pending, approved, revoked, expired)
;; @value approved-at: uint - Block height when approved (0 if not approved)
;; @value expires-at: uint - Block height when grant expires
;; @value purpose: string-ascii 256 - Research purpose for the access request
(define-map access-grants
  { grant-id: uint }
  {
    requester: principal,
    data-owner: principal,
    policy-id: uint,
    status: (string-ascii 10),
    approved-at: uint,
    expires-at: uint,
    purpose: (string-ascii 256)
  }
)

;; @desc Role permissions - defines what each role can do
;; @key role: string-ascii 20 - The role name
;; @value can-request: bool - Can request data access
;; @value can-approve: bool - Can approve access requests
;; @value can-audit: bool - Can view audit logs
;; @value can-revoke: bool - Can revoke access grants
(define-map role-permissions
  { role: (string-ascii 20) }
  {
    can-request: bool,
    can-approve: bool,
    can-audit: bool,
    can-revoke: bool
  }
)

;; public functions
;;

;; @desc Register a new user with a specific role
;; @param user: principal - The user to register
;; @param role: string-ascii 20 - The role to assign
;; @param institution: principal - The institution the user belongs to
;; @returns (response bool uint) - Returns (ok true) on success
(define-public (register-user (user principal) (role (string-ascii 20)) (institution principal))
  (let
    (
      (existing-user (map-get? user-roles { user: user }))
    )
    ;; Only admin or contract owner can register users
    (asserts! (or (is-eq tx-sender CONTRACT_OWNER) (is-admin tx-sender)) ERR_NOT_ADMIN)

    ;; Validate role
    (asserts! (is-valid-role role) ERR_INVALID_ROLE)

    ;; Check if user is already registered
    (asserts! (is-none existing-user) ERR_USER_ALREADY_REGISTERED)

    ;; Register the user
    (ok (map-set user-roles
      { user: user }
      {
        role: role,
        institution: institution,
        registered-at: stacks-block-height,
        is-active: true
      }
    ))
  )
)

;; @desc Create a new access policy for a dataset
;; @param data-id: string-ascii 64 - Identifier for the dataset
;; @param policy-type: string-ascii 20 - Type of policy (open, restricted, approval-required)
;; @param expiry: uint - Block height when policy expires (0 = never expires)
;; @returns (response uint uint) - Returns (ok policy-id) on success
(define-public (create-access-policy (data-id (string-ascii 64)) (policy-type (string-ascii 20)) (expiry uint))
  (let
    (
      (new-policy-id (+ (var-get policy-id-nonce) u1))
    )
    ;; Only data owners can create policies
    (asserts! (is-data-owner tx-sender) ERR_NOT_DATA_OWNER)

    ;; Validate policy type
    (asserts! (is-valid-policy-type policy-type) ERR_INVALID_POLICY)

    ;; Validate expiry (must be 0 or in the future)
    (asserts! (or (is-eq expiry u0) (> expiry stacks-block-height)) ERR_INVALID_EXPIRY)

    ;; Create the policy
    (map-set access-policies
      { policy-id: new-policy-id }
      {
        data-owner: tx-sender,
        data-id: data-id,
        policy-type: policy-type,
        created-at: stacks-block-height,
        expires-at: expiry,
        is-active: true
      }
    )

    ;; Increment the nonce
    (var-set policy-id-nonce new-policy-id)

    (ok new-policy-id)
  )
)

;; @desc Request access to a dataset
;; @param policy-id: uint - The policy ID to request access under
;; @param purpose: string-ascii 256 - Research purpose for the access request
;; @returns (response uint uint) - Returns (ok grant-id) on success
(define-public (request-access (policy-id uint) (purpose (string-ascii 256)))
  (let
    (
      (policy (unwrap! (map-get? access-policies { policy-id: policy-id }) ERR_POLICY_NOT_FOUND))
      (new-grant-id (+ (var-get grant-id-nonce) u1))
      (data-owner (get data-owner policy))
    )
    ;; Only researchers can request access
    (asserts! (is-researcher tx-sender) ERR_UNAUTHORIZED)

    ;; Policy must be active
    (asserts! (get is-active policy) ERR_POLICY_INACTIVE)

    ;; Policy must not be expired
    (asserts! (or (is-eq (get expires-at policy) u0) (> (get expires-at policy) stacks-block-height)) ERR_POLICY_EXPIRED)

    ;; Create the access grant
    (map-set access-grants
      { grant-id: new-grant-id }
      {
        requester: tx-sender,
        data-owner: data-owner,
        policy-id: policy-id,
        status: STATUS_PENDING,
        approved-at: u0,
        expires-at: u0,
        purpose: purpose
      }
    )

    ;; Increment the nonce
    (var-set grant-id-nonce new-grant-id)

    (ok new-grant-id)
  )
)

;; @desc Approve an access request
;; @param grant-id: uint - The grant ID to approve
;; @param expiry: uint - Block height when the grant expires
;; @returns (response bool uint) - Returns (ok true) on success
(define-public (approve-access (grant-id uint) (expiry uint))
  (let
    (
      (grant (unwrap! (map-get? access-grants { grant-id: grant-id }) ERR_GRANT_NOT_FOUND))
    )
    ;; Only the data owner can approve
    (asserts! (is-eq tx-sender (get data-owner grant)) ERR_NOT_DATA_OWNER)

    ;; Grant must be pending
    (asserts! (is-eq (get status grant) STATUS_PENDING) ERR_UNAUTHORIZED)

    ;; Expiry must be in the future
    (asserts! (> expiry stacks-block-height) ERR_INVALID_EXPIRY)

    ;; Update the grant
    (ok (map-set access-grants
      { grant-id: grant-id }
      (merge grant {
        status: STATUS_APPROVED,
        approved-at: stacks-block-height,
        expires-at: expiry
      })
    ))
  )
)

;; @desc Revoke an access grant
;; @param grant-id: uint - The grant ID to revoke
;; @returns (response bool uint) - Returns (ok true) on success
(define-public (revoke-access (grant-id uint))
  (let
    (
      (grant (unwrap! (map-get? access-grants { grant-id: grant-id }) ERR_GRANT_NOT_FOUND))
    )
    ;; Only the data owner or admin can revoke
    (asserts! (or (is-eq tx-sender (get data-owner grant)) (is-admin tx-sender)) ERR_UNAUTHORIZED)

    ;; Update the grant status
    (ok (map-set access-grants
      { grant-id: grant-id }
      (merge grant { status: STATUS_REVOKED })
    ))
  )
)

;; @desc Deactivate an access policy
;; @param policy-id: uint - The policy ID to deactivate
;; @returns (response bool uint) - Returns (ok true) on success
(define-public (deactivate-policy (policy-id uint))
  (let
    (
      (policy (unwrap! (map-get? access-policies { policy-id: policy-id }) ERR_POLICY_NOT_FOUND))
    )
    ;; Only the data owner can deactivate their policy
    (asserts! (is-eq tx-sender (get data-owner policy)) ERR_NOT_DATA_OWNER)

    ;; Update the policy
    (ok (map-set access-policies
      { policy-id: policy-id }
      (merge policy { is-active: false })
    ))
  )
)

;; read only functions
;;

;; @desc Get a user's role information
;; @param user: principal - The user to query
;; @returns (optional { role, institution, registered-at, is-active })
(define-read-only (get-user-role (user principal))
  (map-get? user-roles { user: user })
)

;; @desc Get an access policy by ID
;; @param policy-id: uint - The policy ID to query
;; @returns (optional { data-owner, data-id, policy-type, created-at, expires-at, is-active })
(define-read-only (get-access-policy (policy-id uint))
  (map-get? access-policies { policy-id: policy-id })
)

;; @desc Get an access grant by ID
;; @param grant-id: uint - The grant ID to query
;; @returns (optional { requester, data-owner, policy-id, status, approved-at, expires-at, purpose })
(define-read-only (get-access-grant (grant-id uint))
  (map-get? access-grants { grant-id: grant-id })
)

;; @desc Check the status of an access grant
;; @param grant-id: uint - The grant ID to check
;; @returns (response string-ascii 10 uint) - Returns (ok status) on success
(define-read-only (get-access-status (grant-id uint))
  (let
    (
      (grant (unwrap! (map-get? access-grants { grant-id: grant-id }) ERR_GRANT_NOT_FOUND))
    )
    ;; Check if grant is expired
    (if (and
          (is-eq (get status grant) STATUS_APPROVED)
          (> stacks-block-height (get expires-at grant))
          (> (get expires-at grant) u0))
      (ok STATUS_EXPIRED)
      (ok (get status grant))
    )
  )
)

;; @desc Check if a user has active access to a dataset
;; @param user: principal - The user to check
;; @param grant-id: uint - The grant ID to verify
;; @returns (response bool uint) - Returns (ok true) if access is valid
(define-read-only (has-active-access (user principal) (grant-id uint))
  (let
    (
      (grant (unwrap! (map-get? access-grants { grant-id: grant-id }) ERR_GRANT_NOT_FOUND))
    )
    ;; Check if user is the requester
    (asserts! (is-eq user (get requester grant)) ERR_UNAUTHORIZED)

    ;; Check if grant is approved
    (asserts! (is-eq (get status grant) STATUS_APPROVED) ERR_UNAUTHORIZED)

    ;; Check if grant is not expired
    (asserts! (or (is-eq (get expires-at grant) u0) (> (get expires-at grant) stacks-block-height)) ERR_GRANT_EXPIRED)

    (ok true)
  )
)

;; @desc Get the current policy ID nonce
;; @returns uint - The current policy ID counter
(define-read-only (get-policy-id-nonce)
  (var-get policy-id-nonce)
)

;; @desc Get the current grant ID nonce
;; @returns uint - The current grant ID counter
(define-read-only (get-grant-id-nonce)
  (var-get grant-id-nonce)
)

;; @desc Get role permissions for a specific role
;; @param role: string-ascii 20 - The role to query
;; @returns (optional { can-request, can-approve, can-audit, can-revoke })
(define-read-only (get-role-permissions (role (string-ascii 20)))
  (map-get? role-permissions { role: role })
)

;; private functions
;;

;; @desc Check if a principal is an admin
;; @param user: principal - The user to check
;; @returns bool - True if user is admin
(define-private (is-admin (user principal))
  (match (map-get? user-roles { user: user })
    user-data (and (is-eq (get role user-data) ROLE_ADMIN) (get is-active user-data))
    false
  )
)

;; @desc Check if a principal is a data owner
;; @param user: principal - The user to check
;; @returns bool - True if user is data owner
(define-private (is-data-owner (user principal))
  (match (map-get? user-roles { user: user })
    user-data (and (is-eq (get role user-data) ROLE_DATA_OWNER) (get is-active user-data))
    false
  )
)

;; @desc Check if a principal is a researcher
;; @param user: principal - The user to check
;; @returns bool - True if user is researcher
(define-private (is-researcher (user principal))
  (match (map-get? user-roles { user: user })
    user-data (and (is-eq (get role user-data) ROLE_RESEARCHER) (get is-active user-data))
    false
  )
)

;; @desc Check if a principal is an auditor
;; @param user: principal - The user to check
;; @returns bool - True if user is auditor
(define-private (is-auditor (user principal))
  (match (map-get? user-roles { user: user })
    user-data (and (is-eq (get role user-data) ROLE_AUDITOR) (get is-active user-data))
    false
  )
)

;; @desc Validate if a role is valid
;; @param role: string-ascii 20 - The role to validate
;; @returns bool - True if role is valid
(define-private (is-valid-role (role (string-ascii 20)))
  (or
    (is-eq role ROLE_ADMIN)
    (is-eq role ROLE_DATA_OWNER)
    (is-eq role ROLE_RESEARCHER)
    (is-eq role ROLE_AUDITOR)
  )
)

;; @desc Validate if a policy type is valid
;; @param policy-type: string-ascii 20 - The policy type to validate
;; @returns bool - True if policy type is valid
(define-private (is-valid-policy-type (policy-type (string-ascii 20)))
  (or
    (is-eq policy-type POLICY_TYPE_OPEN)
    (is-eq policy-type POLICY_TYPE_RESTRICTED)
    (is-eq policy-type POLICY_TYPE_APPROVAL)
  )
)

;; Initialize role permissions
;; This is executed once when the contract is deployed
(map-set role-permissions { role: ROLE_ADMIN } { can-request: false, can-approve: true, can-audit: true, can-revoke: true })
(map-set role-permissions { role: ROLE_DATA_OWNER } { can-request: false, can-approve: true, can-audit: false, can-revoke: true })
(map-set role-permissions { role: ROLE_RESEARCHER } { can-request: true, can-approve: false, can-audit: false, can-revoke: false })
(map-set role-permissions { role: ROLE_AUDITOR } { can-request: false, can-approve: false, can-audit: true, can-revoke: false })

;; Register the contract owner as admin
(map-set user-roles
  { user: CONTRACT_OWNER }
  {
    role: ROLE_ADMIN,
    institution: CONTRACT_OWNER,
    registered-at: u0,
    is-active: true
  }
)
